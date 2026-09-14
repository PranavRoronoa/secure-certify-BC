"""The single inference entry point.

`analyze(payload) -> dict` is the ONLY function Node calls. Everything else in
this package is an implementation detail behind it.

The function is total: it does not raise. Every failure - bad request, missing
file, absent model, unexpected exception - comes back as a valid response
envelope with `model_status` and `error` set. A caller that gets a dict can
always render it; a caller never has to interpret a traceback.

Today every path lands on `model_status: "unavailable"`, because no model has
been trained. That is the correct answer, not a placeholder to be replaced by
a fake score.
"""

from __future__ import annotations

import time

from . import anomaly, artifacts, classifier, features, preprocessing, visual
from .contract import (
    ContractViolation,
    InvalidRequest,
    make_indicator,
    make_response,
    validate_request,
)
from .errors import AnalysisError, ErrorCode, make_error

# --- risk bands ------------------------------------------------------------
#
# These are NOT invented. They are the validation-calibrated operating points
# Phase 2B's own evaluation computed (data/results/classifier_baseline.json,
# `val_calibrated_thresholds`), chosen on the validation split and never on
# test or unseen_template.
#
#   0.852455  the threshold that flags 1% of validation genuine documents
#   0.723111  the threshold that flags 5% of them
#
# What they actually cost, measured on held-out data with these exact values:
#
#   split             threshold   realized FPR   recall
#   test              0.852455       2.4%         0.186
#   test              0.723111       8.3%         0.312
#   unseen_template   0.852455       2.0%         0.178
#   unseen_template   0.723111       7.2%         0.268
#
# So a HIGH band is roughly a 2% false-positive rate and catches under a fifth
# of this generator's forgeries. That is a weak detector used as one input to a
# human review, which is exactly what it is deployed as. The realized rates run
# 1.4-1.7x above target, so the bands are advisory bands and not a guarantee.
HIGH_RISK_THRESHOLD = 0.852455
MEDIUM_RISK_THRESHOLD = 0.723111

RISK_BAND_PROVENANCE = {
    "source": "Phase 2B validation-calibrated FPR targets",
    "calibration_split": "val",
    "high_threshold": HIGH_RISK_THRESHOLD,
    "high_target_fpr": 0.01,
    "medium_threshold": MEDIUM_RISK_THRESHOLD,
    "medium_target_fpr": 0.05,
    "measured_realized_fpr": {
        "test": {"high": 0.0238, "medium": 0.0833},
        "unseen_template": {"high": 0.0200, "medium": 0.0717},
    },
    "note": ("thresholds transfer 1.4-1.7x above their target false-positive "
             "rate on held-out data; bands are advisory, not calibrated "
             "guarantees"),
}

# The stages that are actually SERVED. Deliberately not all of them:
#
#   classifier  the frozen Phase 2B XGBoost - the production model.
#   anomaly     the Phase 2A Isolation Forest, reported as a SECOND, separate
#               number. It never enters the risk decision.
#   visual      NOT served. Phase 2C trained it, but serving needs Stage 1
#               preprocessing, which does not exist.
#   fusion      NOT served. Phases 2D and 2H both measured a fusion and both
#               rejected it - blending lost more on unseen templates than it
#               gained. There is deliberately no combined score here.
PRIMARY_STAGE = "classifier"
SECONDARY_STAGES = ("anomaly",)
NOT_SERVED = {
    "visual": "serving requires Stage 1 preprocessing, which is not implemented",
    "fusion": "measured and rejected in Phase 2D and Phase 2H; never deployed",
}


def risk_level_for(score):
    """Map the CLASSIFIER probability to a band. None -> UNKNOWN, never LOW.

    The distinction matters: "we have no signal" and "we looked and found
    nothing concerning" must not render identically to a human reviewer, so a
    missing score is UNKNOWN and never falls through to LOW.

    Only the classifier's probability reaches this function. The anomaly score
    is reported alongside it but is not blended in - combining them is fusion,
    and fusion was measured twice and rejected both times.
    """
    if score is None:
        return "UNKNOWN"
    if score >= HIGH_RISK_THRESHOLD:
        return "HIGH"
    if score >= MEDIUM_RISK_THRESHOLD:
        return "MEDIUM"
    return "LOW"


def _stage_availability():
    """Which SERVED stages could run right now."""
    return {
        "classifier": classifier.is_available(),
        "anomaly": anomaly.is_available(),
    }


def _served_stages():
    """The stages that actually ran, for the response's provenance block.

    Not the artifacts on disk: the visual model is present and deliberately
    not served, and saying otherwise would overstate what produced the score.
    """
    available = _stage_availability()
    return [name for name in (PRIMARY_STAGE,) + SECONDARY_STAGES
            if available.get(name)]


# Feature names that are worth showing a human. All are schema feature names,
# none is on schema.EXCLUDED_INPUTS, and every one of them is a statement about
# the document rather than about the platform's own records.
EVIDENCE_FLAGS = (
    "name_mismatch",
    "date_order_violation",
    "issue_date_in_future",
    "student_uid_printed_matches",
    "certificate_name_mismatch",
)


def _evidence_summary(vector):
    """A small, human-readable digest of what the features actually said.

    Names and booleans only. This is the "why" a reviewer needs next to a
    number, and it is built from the same sparse dict the model consumed, so it
    cannot describe a different document from the one that was scored.
    """
    from .features import schema as _schema

    measured = sorted(vector)
    flags = {}
    for name in EVIDENCE_FLAGS:
        if name in vector:
            flags[name] = vector[name]

    # Belt and braces: the digest is built from feature names, and a feature
    # name can never be an excluded input, but the assertion is cheap and this
    # is the one place feature content reaches a response.
    offending = _schema.EXCLUDED_INPUTS.intersection(flags)
    if offending:
        raise ContractViolation(
            "evidence summary carried authoritative fields: %s" % sorted(offending))

    return {
        "features_measured": len(measured),
        "features_total": _schema.FEATURE_COUNT,
        "ocr_status": vector.get("ocr_status"),
        "flags": flags,
    }


def analyze(payload: dict) -> dict:
    """Analyse one certificate. Returns a response envelope; never raises.

    payload: see contract.validate_request / ml/README.md.
    """
    started = time.monotonic()
    request_id = None

    def elapsed():
        return int((time.monotonic() - started) * 1000)

    try:
        request = validate_request(payload)
        request_id = request.get("request_id")

        available = _stage_availability()

        # Nothing to run. Report it plainly rather than returning zeros.
        if not any(available.values()):
            return make_response(
                model_status="unavailable",
                risk_level="UNKNOWN",
                indicators=[
                    make_indicator(
                        code="model_not_trained",
                        severity="LOW",
                        message=(
                            "Machine-learning analysis is not available in this "
                            "environment; no trained model is installed. The "
                            "rule-based checks are unaffected."
                        ),
                        source="classifier",
                        evidence=None,
                    )
                ],
                model=artifacts.describe(primary=PRIMARY_STAGE, served=_served_stages()),
                error=make_error(
                    ErrorCode.MODEL_UNAVAILABLE,
                    "No trained fraud-detection model is available yet.",
                ),
                duration_ms=elapsed(),
                request_id=request_id,
            )

        # --- the served pipeline -----------------------------------------
        #
        # Stage 1 preprocessing is NOT called. It raises MODEL_UNAVAILABLE and
        # only the visual stage ever needed it; since Phase 2E the extractor
        # decodes the image itself for the 18 image-forensic features. Calling
        # it here would fail every request for a stage that is not served.
        #
        # The path is still re-checked for containment. Node resolved it
        # through resolveSafeFilePath() already, and this process re-checks
        # rather than trusting, because a path is the one field that decides
        # which bytes get opened.
        file_path = (request.get("file") or {}).get("path")
        if file_path:
            preprocessing.resolve_and_check(file_path)

        # The model was fitted and validated on PNG only. views.py states the
        # limitation plainly: a score computed for a PDF, a JPEG or a failed
        # OCR is NOT equivalent to one computed for the inputs the corpus
        # contained, and nothing about the model behaviour there has been
        # measured. Refusing is the honest answer; emitting a number whose
        # validity is unknown would be worse than emitting none.
        file_type = (request.get("certificate") or {}).get("file_type")
        if not preprocessing.supported(file_type):
            raise AnalysisError(
                ErrorCode.UNSUPPORTED_FORMAT,
                "Model analysis supports JPG and PNG certificates only; this "
                "file type was not scored.")

        vector = features.extract(request)

        indicators = []

        # The production model. Its probability, and only its probability,
        # decides the risk band.
        fraud_probability, classifier_indicators = classifier.predict(vector)
        indicators.extend(classifier_indicators)

        # A second, independent opinion - reported, never blended. The
        # Isolation Forest never saw a forgery, so when it disagrees with the
        # classifier the disagreement is informative and belongs in front of a
        # reviewer rather than averaged away.
        anomaly_score = None
        if anomaly.is_available():
            anomaly_score, anomaly_indicators = anomaly.score(vector)
            indicators.extend(anomaly_indicators)

        indicators.append(make_indicator(
            code="evidence_summary",
            severity="LOW",
            message="Features the model actually measured on this document.",
            source="structural",
            evidence=_evidence_summary(vector),
        ))

        degraded = not all(available.values())

        return make_response(
            model_status="degraded" if degraded else "ready",
            # The CLASSIFIER probability, not a combination of scores.
            risk_level=risk_level_for(fraud_probability),
            fraud_probability=fraud_probability,
            anomaly_score=anomaly_score,
            confidence=None,
            indicators=indicators,
            model=artifacts.describe(primary=PRIMARY_STAGE, served=_served_stages()),
            duration_ms=elapsed(),
            request_id=request_id,
        )

    except InvalidRequest as exc:
        return _error_response(ErrorCode.INVALID_REQUEST, str(exc), elapsed(), request_id)
    except AnalysisError as exc:
        return _error_response(exc.code, exc.message, elapsed(), request_id)
    except NotImplementedError as exc:
        # A stage reported itself available but has no implementation. Honest
        # about the cause without pretending the analysis succeeded.
        return _error_response(
            ErrorCode.MODEL_UNAVAILABLE, str(exc) or "Stage not implemented.", elapsed(), request_id
        )
    except ContractViolation:
        # The guard in contract.py fired. Something tried to emit an
        # authoritative field. Fail loudly rather than degrade quietly, but
        # still return a well-formed envelope.
        return _error_response(
            ErrorCode.INTERNAL, "Analysis produced a malformed result.", elapsed(), request_id
        )
    except Exception:
        # Never surface a traceback: it can carry absolute paths and internals.
        return _error_response(
            ErrorCode.INTERNAL, "Analysis failed unexpectedly.", elapsed(), request_id
        )


def _error_response(code: str, message: str, duration_ms: int, request_id) -> dict:
    return make_response(
        model_status="error" if code == ErrorCode.INTERNAL else "unavailable",
        risk_level="UNKNOWN",
        model=artifacts.describe(primary=PRIMARY_STAGE, served=_served_stages()),
        error=make_error(code, message),
        duration_ms=duration_ms,
        request_id=request_id,
    )
