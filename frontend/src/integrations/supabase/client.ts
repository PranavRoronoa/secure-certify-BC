import type { Database } from './types';

export interface User {
  user_code?: string;
  id: string;
  email?: string;
  user_metadata?: any;
}

export interface Session {
  access_token: string;
  user: User;
}

// API base URL. Empty string (Docker/nginx same-origin) sends requests to the
// current origin, which the reverse proxy forwards to the backend. Falls back
// to the local dev backend when VITE_API_URL is not set at build time.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

class QueryBuilder {
  // Type declarations only: the values are assigned in the constructor.
  declare table: string;
  declare filters: any[];
  declare method: string;
  declare columns: string;
  declare dataPayload: any;
  declare isSingle: boolean;
  declare isMaybeSingle: boolean;
  declare orders: any[];
  declare limitValue: number | null;
  declare offsetValue: number | null;
  declare searchSpec: any;

  constructor(table) {
    this.table = table;
    this.filters = [];
    this.method = 'select';
    this.columns = '*';
    this.dataPayload = null;
    this.isSingle = false;
    this.isMaybeSingle = false;
    // Server-side query options (Phase 1 query engine).
    this.orders = [];
    this.limitValue = null;
    this.offsetValue = null;
    this.searchSpec = null;
  }

  select(columns = '*', options: { count?: string } = {}) {
    if (options.count === 'exact') {
      this.columns = 'exact';
    } else {
      this.columns = columns;
    }
    // A standalone .select() is a read. But when chained after a write
    // (.insert(...).select('id')), it only picks which columns the write
    // returns — it must NOT downgrade the write into a select, or the row
    // data ends up stranded on a filter-less select and gets rejected.
    if (this.method !== 'insert' && this.method !== 'update' && this.method !== 'delete') {
      this.method = 'select';
    }
    return this;
  }

  insert(data) {
    this.method = 'insert';
    this.dataPayload = data;
    return this;
  }

  update(data) {
    this.method = 'update';
    this.dataPayload = data;
    return this;
  }

  delete() {
    this.method = 'delete';
    return this;
  }

  eq(column, value) {
    this.filters.push({ type: 'eq', column, value });
    return this;
  }
  
  neq(column, value) {
    this.filters.push({ type: 'neq', column, value });
    return this;
  }
  
  in(column, values) {
    // Server contract keys the value as `value` (see buildFilterConditions).
    this.filters.push({ type: 'in', column, value: values });
    return this;
  }

  gte(column, value) {
    this.filters.push({ type: 'gte', column, value });
    return this;
  }

  gt(column, value) {
    this.filters.push({ type: 'gt', column, value });
    return this;
  }

  lt(column, value) {
    this.filters.push({ type: 'lt', column, value });
    return this;
  }

  lte(column, value) {
    this.filters.push({ type: 'lte', column, value });
    return this;
  }

  // Case-insensitive substring match. Accepts a bare term or a %pattern%; the
  // surrounding % wildcards (PostgREST style) are stripped and the remainder is
  // matched literally by the server (regex-escaped).
  ilike(column, pattern) {
    const value = String(pattern ?? '').replace(/^%+|%+$/g, '');
    this.filters.push({ type: 'contains', column, value });
    return this;
  }

  contains(column, value) {
    this.filters.push({ type: 'contains', column, value });
    return this;
  }

  // Text search across several columns at once (OR). Powers grid search boxes.
  search(term, columns) {
    this.searchSpec = { term, columns };
    return this;
  }

  single() {
    this.isSingle = true;
    return this;
  }

  maybeSingle() {
    this.isMaybeSingle = true;
    return this;
  }
  
  order(column, options: { ascending?: boolean } = {}) {
    this.orders.push({ column, ascending: options.ascending !== false });
    return this;
  }

  limit(n) {
    this.limitValue = n;
    return this;
  }

  // Inclusive [from, to] row range, PostgREST style → server limit/offset.
  range(from, to) {
    this.offsetValue = from;
    this.limitValue = to - from + 1;
    return this;
  }

  async execute() {
    try {
      const response = await fetch(`${API_URL}/api/query`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${localStorage.getItem('supabase.auth.token') || ''}`
        },
        body: JSON.stringify({
          table: this.table,
          method: this.method,
          columns: this.columns,
          filters: this.filters,
          data: this.dataPayload,
          order: this.orders.length ? this.orders : undefined,
          limit: this.limitValue ?? undefined,
          offset: this.offsetValue ?? undefined,
          search: this.searchSpec ?? undefined,
        })
      });

      if (!response.ok) {
        let msg = `Request failed (${response.status})`;
        try {
          const body = await response.json();
          if (body?.error) msg = body.error;
        } catch (_) { /* non-JSON error body */ }
        throw new Error(msg);
      }

      const res = await response.json();
      if (res.error) throw new Error(res.error);

      let finalData = res.data;
      if (Array.isArray(finalData)) {
        finalData.forEach(row => {
          for (const key in row) {
            const v = row[key];
            if (typeof v === 'string' && v.startsWith('[')) {
              try { const parsed = JSON.parse(v); if (Array.isArray(parsed)) row[key] = parsed; } catch (_) {}
            }
          }
        });
      } else if (finalData && typeof finalData === 'object') {
        for (const key in finalData) {
          const v = finalData[key];
          if (typeof v === 'string' && v.startsWith('[')) {
            try { const parsed = JSON.parse(v); if (Array.isArray(parsed)) finalData[key] = parsed; } catch (_) {}
          }
        }
      }

      if (this.isSingle || this.isMaybeSingle) {
        finalData = Array.isArray(finalData) && finalData.length > 0 ? finalData[0] : null;
        if (this.isSingle && !finalData) throw new Error("No row found");
      }
      
      if (this.columns === 'exact') {
        return { data: finalData, count: res.count, error: null };
      }

      // When the caller paginated (limit/range), surface count + hasMore so a
      // grid can render page controls; otherwise keep the plain { data } shape.
      if (res.count !== undefined) {
        return { data: finalData, count: res.count, hasMore: res.hasMore, error: null };
      }

      return { data: finalData, error: null };
    } catch (error) {
      return { data: null, error };
    }
  }

  // Make it awaitable
  then(onfulfilled, onrejected) {
    return this.execute().then(onfulfilled, onrejected);
  }
}

class AuthClient {
  declare listeners: Set<any>;

  constructor() {
    this.listeners = new Set();
  }
  
  async signUp({ email, password, options }) {
    try {
      const response = await fetch(`${API_URL}/auth/v1/signup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password, data: options?.data })
      });
      const data = await response.json();
      if (data.error) throw new Error(data.error);
      
      if (data.session) {
        localStorage.setItem('supabase.auth.token', data.session.access_token);
        this._notify('SIGNED_IN', data.session);
      }
      return { data, error: null };
    } catch (error) {
      return { data: null, error };
    }
  }

  async signInWithPassword({ email, password }) {
    try {
      const response = await fetch(`${API_URL}/auth/v1/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
      });
      const data = await response.json();
      if (data.error) throw new Error(data.error);
      
      if (data.session) {
        localStorage.setItem('supabase.auth.token', data.session.access_token);
        this._notify('SIGNED_IN', data.session);
      }
      return { data, error: null };
    } catch (error) {
      return { data: null, error };
    }
  }
  
  async signInWithOAuth() {
    return { data: null, error: new Error("OAuth not implemented locally") };
  }

  async signOut() {
    try {
      await fetch(`${API_URL}/auth/v1/logout`, {
        method: 'POST',
        headers: {
          'Authorization': `Bearer ${localStorage.getItem('supabase.auth.token') || ''}`
        }
      });
    } catch (e) {}
    localStorage.removeItem('supabase.auth.token');
    this._notify('SIGNED_OUT', null);
    return { error: null };
  }

  async getSession() {
    try {
      const response = await fetch(`${API_URL}/auth/v1/session`, {
        headers: {
          'Authorization': `Bearer ${localStorage.getItem('supabase.auth.token') || ''}`
        }
      });
      const data = await response.json();
      return { data: { session: data.session }, error: null };
    } catch (error) {
      return { data: { session: null }, error: null };
    }
  }

  async getUser() {
    const { data } = await this.getSession();
    return { data: { user: data?.session?.user || null }, error: null };
  }

  onAuthStateChange(callback) {
    this.listeners.add(callback);
    // Initial call
    this.getSession().then(({ data }) => callback('INITIAL_SESSION', data.session));
    return {
      data: {
        subscription: {
          unsubscribe: () => this.listeners.delete(callback)
        }
      }
    };
  }

  _notify(event, session) {
    this.listeners.forEach(cb => cb(event, session));
  }
}

class StorageClient {
  from(bucket) {
    return {
      upload: async (path, file) => {
        const formData = new FormData();
        formData.append('file', file);
        try {
          const response = await fetch(`${API_URL}/storage/v1/object/${bucket}/${path}`, {
            method: 'POST',
            body: formData,
            headers: {
              'Authorization': `Bearer ${localStorage.getItem('supabase.auth.token') || ''}`
            }
          });
          const data = await response.json();
          if (data.error) throw new Error(data.error);
          return { data, error: null };
        } catch (error) {
          return { data: null, error };
        }
      },
      getPublicUrl: (path) => {
        return { data: { publicUrl: `${API_URL}/uploads/${bucket}/${path}` } };
      }
    };
  }
}

class LocalSupabaseClient {
  declare auth: AuthClient;
  declare storage: StorageClient;
  declare channels: Map<string, any>;

  constructor() {
    this.auth = new AuthClient();
    this.storage = new StorageClient();
    this.channels = new Map();
  }

  from(table) {
    return new QueryBuilder(table);
  }

  channel(name) {
    let ws = this.channels.get(name);
    if (!ws) {
      // Very basic mock for channel
      ws = {
        on: (event, filter, callback) => {
          // Store callbacks or set up actual WS connection
          // We will mock real-time events for now
          return ws;
        },
        subscribe: () => {}
      };
      this.channels.set(name, ws);
    }
    return ws;
  }
  
  removeChannel(channel) {
    // no-op mock
  }
}

export const supabase = new LocalSupabaseClient() as any;