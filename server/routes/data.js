import express from 'express';
import crypto from 'crypto';
import mongoose from 'mongoose';
import {
  MODELS,
  buildFilterConditions,
  buildSearchConditions,
  mergeConditions,
  buildSort,
  resolvePagination,
  QueryError,
} from '../db.js';
import { requireAuth, authorizeDataRequest } from '../middleware/authorize.js';
import { syncCertificateAccessGrants } from '../services/grants.js';
import { syncRevocationToChain } from '../services/certificateChainSync.js';
import { recordTrackingEvent } from '../services/tracking.js';
import { rateLimit } from '../utils/rateLimit.js';
import { broadcast, publishTrackingEvent } from '../services/realtime.js';
import { User, Certificate } from '../models/index.js';
import { secureCertificate } from '../services/security/attestation.js';

const router = express.Router();

const queryLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 300,
  keyFn: (req) => req.ip,
});

const uidLookupLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  keyFn: (req) => req.ip,
});

function isStudentUidLookup(req) {
  const body = req.body || {};
  if (body.method !== 'select') return false;
  if (body.table !== 'certificates' && body.table !== 'profiles') return false;
  return (
    Array.isArray(body.filters) &&
    body.filters.some((f) => f && f.type === 'eq' && f.column === 'student_uid')
  );
}

function limitUidLookups(req, res, next) {
  if (!isStudentUidLookup(req)) return next();
  return uidLookupLimiter(req, res, next);
}

// Identifies the document by `id` (the platform's stable string id), falling
// back to the mongo _id when the caller supplies one but the model has no
// separate `id` field.
function idQuery({ idColumn, value }) {
  if (idColumn === '_id' && mongoose.isObjectIdOrHexString(value)) {
    return { _id: value };
  }
  return { [idColumn]: value };
}

router.post(
  '/query',
  queryLimiter,
  limitUidLookups,
  requireAuth,
  authorizeDataRequest,
  async (req, res) => {
    const {
      table, method, columns = '*', filters = [], data, idColumn = 'id',
      order, limit, offset, search,
    } = req.body;

    // Remove Mongoose-only fields so responses match the PostgREST column
    // contract the frontend expects.
    function cleanRow(row) {
      if (!row) return row;
      const copy = { ...row };
      delete copy._id;
      delete copy.__v;
      return copy;
    }

    if (req.__forceEmpty) {
      // A grant-less interviewer has no certificates to see, but a count
      // request must still honour the PostgREST-style `{ data, count }`
      // contract the frontend relies on — returning only `{ data: [] }` makes
      // every dashboard/stat query read as a crash or as "nothing loaded".
      if (columns === 'exact') {
        return res.json({ data: [], count: 0 });
      }
      return res.json({ data: [] });
    }

    const Model = MODELS[table];
    if (!Model) {
      return res.status(400).json({ error: `Access to table "${table}" is not permitted` });
    }

    try {
      const conditions = buildFilterConditions(filters);

      // -- select -----------------------------------------------------------
      if (method === 'select') {
        // Text search across columns (validated in the authorize layer) is
        // combined with the structured filters.
        const searchCond = buildSearchConditions(search);
        const where = mergeConditions(conditions, searchCond);

        if (columns === 'exact') {
          const count = await Model.countDocuments(where);
          return res.json({ data: [], count });
        }

        let projection = undefined;
        if (typeof columns === 'string' && columns !== '*') {
          projection = columns
            .split(',')
            .map((c) => c.trim())
            .reduce((acc, c) => {
              if (c !== '_id') acc[c] = 1;
              return acc;
            }, {});
          projection._id = 0;
        }

        const sort = buildSort(order);
        const { limit: lim, offset: off, hasLimit } = resolvePagination({ limit, offset });

        let q = Model.find(where, projection);
        if (sort) q = q.sort(sort);
        q = q.skip(off).limit(lim);
        const rows = (await q.lean()).map(cleanRow);

        // Return pagination metadata whenever the caller opted into paging.
        // Legacy callers that send no limit still get the same { data } shape
        // (rows capped at the safety bound so this can never be unbounded).
        if (hasLimit) {
          const count = await Model.countDocuments(where);
          return res.json({ data: rows, count, hasMore: off + rows.length < count });
        }
        return res.json({ data: rows });
      }

      // -- insert -----------------------------------------------------------
      if (method === 'insert') {
        const isArray = Array.isArray(data);
        const items = isArray ? data : [data];

        items.forEach((item) => {
          if (!item[idColumn]) {
            item[idColumn] = crypto.randomUUID();
          }
        });

        const inserted = await Model.create(items);
        const cleanRows = inserted.map((doc) => cleanRow(doc.toObject()));
        cleanRows.forEach((row) => broadcast({ event: 'INSERT', table, payload: { new: row } }));

        if (table === 'certificates') {
          for (const row of cleanRows) {
            // The full actor object, not just a code: tracking records the id
            // and the role alongside the display code so "was this the owner or
            // the provider?" is answerable later without a second lookup.
            await recordTrackingEvent(
              row.id,
              row.status === 'draft' ? 'created' : 'issued',
              req.authUser || null,
              { status: row.status, provider: row.provider_id }
            );
          }
        }

        if (table === 'certificates') {
          // Sign and register in the background. Issuance has already
          // succeeded and must not wait for, or fail with, the blockchain.
          // Providers the coordinator has not approved are skipped.
          for (const row of cleanRows) {
            if (row.status !== 'issued') continue;
            Certificate.findOne({ id: row.id }).lean()
              .then((cert) => secureCertificate(cert, req.authUser))
              .catch((err) => {
                // Unapproved issuers and already-expired certificates are expected, not failures.
                if (!['ISSUER_NOT_TRUSTED', 'NOT_SIGNABLE'].includes(err.code)) {
                  console.error('Automatic signing failed for certificate %s: %s', row.id, err.message);
                }
              });
          }
        }

        return res.json({ data: cleanRows });
      }

      // -- update -----------------------------------------------------------
      if (method === 'update') {
        const setData = {};
        for (const [key, value] of Object.entries(data || {})) {
          setData[key] = value;
        }

        // findOneAndUpdate is atomic: the read and write happen as one
        // operation so no other request can interleave between them.
        const updatedRows = [];
        let doc = await Model.findOneAndUpdate(conditions, { $set: setData }, { new: true }).lean();
        if (doc) {
          updatedRows.push(cleanRow(doc));
        }

        updatedRows.forEach((row) => broadcast({ event: 'UPDATE', table, payload: { new: row } }));

        if (table === 'access_requests') {
          for (const row of updatedRows) {
            // Approving or denying a request mints or withdraws real grants, and
            // that is a change to who can see a certificate — so it goes on the
            // certificate's own trail, not just the request's status field.
            const { granted, revoked: withdrawn } = await syncCertificateAccessGrants(row.id);
            const interviewer = await User.findOne({ id: row.interviewer_id })
              .select('user_code')
              .lean();
            const at = new Date().toISOString();

            for (const certId of granted) {
              await recordTrackingEvent(
                certId,
                'access_granted',
                req.authUser,
                {
                  interviewerUserCode: interviewer?.user_code || null,
                  permissions: null,
                  source: 'access_request',
                },
                { at }
              );
              publishTrackingEvent('certificate', certId, {
                action: 'access_granted',
                at,
                actor_user_code: req.authUser?.userCode || null,
              });
            }

            for (const certId of withdrawn) {
              await recordTrackingEvent(
                certId,
                'access_revoked',
                req.authUser,
                { interviewerUserCode: interviewer?.user_code || null, source: 'access_request' },
                { at }
              );
              publishTrackingEvent('certificate', certId, {
                action: 'access_revoked',
                at,
                actor_user_code: req.authUser?.userCode || null,
              });
            }
          }
        }

        let blockchainSync = null;
        if (table === 'certificates' && data && data.status === 'revoked') {
          const reports = [];
          for (const row of updatedRows) {
            reports.push(await syncRevocationToChain(row));
          }
          if (reports.length) blockchainSync = reports.length === 1 ? reports[0] : reports;
        }

        return res.json(blockchainSync
          ? { data: updatedRows, blockchain: blockchainSync }
          : { data: updatedRows });
      }

      // -- delete -----------------------------------------------------------
      if (method === 'delete') {
        // findOneAndDelete atomically removes the document and returns it,
        // eliminating the TOCTOU gap between a separate find and deleteMany.
        const deletedRows = [];
        let doc = await Model.findOneAndDelete(conditions).lean();
        if (doc) {
          deletedRows.push(cleanRow(doc));
        }

        deletedRows.forEach((row) => broadcast({ event: 'DELETE', table, payload: { old: row } }));

        return res.json({ data: deletedRows });
      }

      return res.status(400).json({ error: 'Unknown method' });
    } catch (err) {
      if (err instanceof QueryError) {
        return res.status(err.status || 400).json({ error: err.message });
      }
      console.error('Data error:', err);
      if (
        err &&
        (err.code === 11000 || (err.message && err.message.includes('duplicate key')))
      ) {
        return res.status(409).json({ error: 'That value is already in use by another record.' });
      }
      res.status(500).json({ error: 'Something went wrong while processing that request.' });
    }
  }
);

export default router;