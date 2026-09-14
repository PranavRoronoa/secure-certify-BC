#!/usr/bin/env python
"""Model-view tests: the layer between the schema and a trained model.

    ml/.venv/Scripts/python.exe ml/tests/test_views.py

Exit 0 only when every assertion passes. Same convention as test_generator.py,
test_features.py and test_pipeline.py.

The property under test is a separation. The canonical 48-feature schema
describes what the pipeline can compute; the model views describe what a model
is actually trained on. Phase 1G found three features constant across all 6,000
corpus samples and variable in production, so the two are no longer the same
set - and the whole point of writing that down is that nothing may quietly
collapse them back together.

Two failure modes are worth more than the rest:

  * The schema fingerprint moving. `schema._canonical()` hashes the canonical
    views, so narrowing one IN PLACE would change it and invalidate every
    artifact. The model views exist as a separate layer precisely so that
    cannot happen, and the literal below is what proves it did not.

  * An artifact loading against the wrong view. A view can narrow while the
    48-feature schema stands still, which means the schema check passes and the
    model is handed a vector of the wrong width. Nothing about that is visible
    at runtime except wrong numbers.
"""

from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

PASSED = 0
FAILED = 0


def check(label, condition, detail=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("  PASS  %s" % label)
    else:
        FAILED += 1
        print("  FAIL  %s %s" % (label, detail))


def section(name):
    print("\n=== %s ===" % name)


def raises(exc_type, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc_type:
        return True
    except Exception:
        return False
    return False


# The fingerprint this build was written against. Pinned as a literal for the
# third time in this repository, and for the same reason: the whole design of
# Phase 1H rests on this value NOT changing while the model views narrow.
FINGERPRINT = "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0"


# --- the canonical schema is untouched --------------------------------------

section("the canonical schema is exactly what it was")

check("still 48 features", S.FEATURE_COUNT == 48, str(S.FEATURE_COUNT))
check("still 48 names in order", len(S.FEATURE_NAMES) == 48)
check("schema fingerprint unchanged",
      S.schema_fingerprint() == FINGERPRINT, S.schema_fingerprint())
check("schema version is still 1.0.0", S.FEATURE_SCHEMA_VERSION == "1.0.0")
check("the canonical anomaly view is still 46", len(S.ANOMALY_FEATURES) == 46)
check("the canonical fusion view is still 48", len(S.FUSION_FEATURES) == 48)
check("28 available_now / 20 future_derived",
      len(S.names_for(availability=S.AVAILABLE_NOW)) == 28
      and len(S.names_for(availability=S.FUTURE_DERIVED)) == 20)

# The three excluded features are excluded from MODELS, not from the schema.
# Dropping them outright is the mistake this asserts against: they are still
# extracted, still carried, still available to provenance and to the rule layer.
for name in V.MODEL_EXCLUDED_FEATURES:
    check("%s is still in the canonical schema" % name, name in S.FEATURE_NAMES)
    check("%s is still in the canonical anomaly view" % name,
          name in S.ANOMALY_FEATURES)
    check("%s has a recorded exclusion reason" % name,
          bool(V.MODEL_EXCLUSION_REASON.get(name)))


# --- the model views --------------------------------------------------------

section("model view composition")

check("three views are defined",
      V.MODEL_VIEW_NAMES == ("anomaly", "fusion", "visual"), str(V.MODEL_VIEW_NAMES))
check("anomaly model view is 43 features",
      len(V.feature_names("anomaly")) == 43, str(len(V.feature_names("anomaly"))))
check("fusion model view is 45 features",
      len(V.feature_names("fusion")) == 45, str(len(V.feature_names("fusion"))))
check("the visual view consumes no tabular feature",
      V.feature_names("visual") == ())

check("anomaly = canonical anomaly minus exactly the three exclusions",
      len(V.feature_names("anomaly")) == len(S.ANOMALY_FEATURES) - 3)
check("fusion = canonical fusion minus exactly the three exclusions",
      len(V.feature_names("fusion")) == len(S.FUSION_FEATURES) - 3)

for view in ("anomaly", "fusion"):
    names = V.feature_names(view)
    for excluded in V.MODEL_EXCLUDED_FEATURES:
        check("%s is absent from the %s model view" % (excluded, view),
              excluded not in names)
    check("every %s feature is a real schema feature" % view,
          all(n in S.BY_NAME for n in names))
    # Order is part of the contract: a vector whose values are right and whose
    # order is not is worse than one that fails, because it still scores.
    canonical = S.ANOMALY_FEATURES if view == "anomaly" else S.FUSION_FEATURES
    check("%s preserves canonical schema order" % view,
          list(names) == [n for n in canonical if n in set(names)])
    check("%s has no duplicates" % view, len(set(names)) == len(names))
    check("%s indices match its names" % view,
          V.feature_indices(view) == tuple(S.FEATURE_INDEX[n] for n in names))
    check("%s indices are strictly increasing" % view,
          list(V.feature_indices(view)) == sorted(V.feature_indices(view)))
    check("%s reports what it dropped" % view,
          set(V.excluded_from(view)) == set(V.MODEL_EXCLUDED_FEATURES))

# The two derived scores must stay out of the anomaly view: an anomaly score
# may not be an input to the model that produces it. Narrowing must not have
# quietly reintroduced them.
check("the anomaly model view still excludes the derived scores",
      not any(S.BY_NAME[n].group == S.GROUP_DERIVED
              for n in V.feature_names("anomaly")))
check("the fusion model view still includes them",
      any(S.BY_NAME[n].group == S.GROUP_DERIVED for n in V.feature_names("fusion")))


# --- determinism ------------------------------------------------------------

section("view definitions are deterministic")

check("feature_names is stable across calls",
      all(V.feature_names(n) == V.feature_names(n) for n in V.MODEL_VIEW_NAMES))
check("feature_indices is stable across calls",
      all(V.feature_indices(n) == V.feature_indices(n) for n in V.MODEL_VIEW_NAMES))
check("model_view() is stable across calls",
      all(V.model_view(n) == V.model_view(n) for n in V.MODEL_VIEW_NAMES))
check("per-view fingerprints are stable",
      all(V.model_view_fingerprint(n) == V.model_view_fingerprint(n)
          for n in V.MODEL_VIEW_NAMES))
check("the all-views fingerprint is stable",
      V.model_view_fingerprint() == V.model_view_fingerprint())
check("each view fingerprints differently",
      len({V.model_view_fingerprint(n) for n in V.MODEL_VIEW_NAMES}) == 3)
check("a view fingerprint is 64 hex chars",
      all(len(V.model_view_fingerprint(n)) == 64 for n in V.MODEL_VIEW_NAMES))

# The view fingerprint folds in the schema fingerprint, so a view naming the
# same 43 features over a different schema cannot hash the same.
check("the view fingerprint is bound to the schema fingerprint",
      S.schema_fingerprint() in V._canonical("anomaly"))
check("model_view() reports the schema it was derived from",
      V.model_view("anomaly")["feature_schema_fingerprint"] == FINGERPRINT)
check("and the canonical feature count",
      V.model_view("fusion")["canonical_feature_count"] == 48)

check("an unknown view is refused, not defaulted",
      raises(V.ViewError, V.feature_names, "no_such_view"))
check("model_view of an unknown view is refused",
      raises(V.ViewError, V.model_view, "classifier"))

# The metadata must survive a round trip, because a sidecar is JSON on disk.
for name in V.MODEL_VIEW_NAMES:
    check("%s view metadata is JSON-serialisable" % name,
          json.loads(json.dumps(V.model_view(name))) == V.model_view(name))


# --- densification through the model views ----------------------------------

section("model input vectors")

sparse = {"ocr_status": "completed", "ocr_overall_confidence": 0.9,
          "ocr_raw_text_length": 0, "name_mismatch": False,
          "file_extension": "png", "file_type_ocr_supported": True}

anomaly = V.anomaly_model_input(sparse)
fusion = V.fusion_model_input(sparse)

check("anomaly input is 43 long", len(anomaly["values"]) == 43)
check("anomaly input carries a 43-long mask", len(anomaly["missing_mask"]) == 43)
check("fusion input is 45 long", len(fusion["values"]) == 45)
check("fusion input carries no mask", "missing_mask" not in fusion)
check("the visual view yields an empty vector, not an error",
      V.model_input("visual", sparse)["values"] == [])

# The excluded features are present in the sparse dict and must not appear in
# either vector - the sparse contract is untouched, the model view is narrower.
check("excluded features are in the sparse dict",
      all(n in sparse for n in V.MODEL_EXCLUDED_FEATURES))
check("but absent from the anomaly vector's names",
      not any(n in anomaly["feature_names"] for n in V.MODEL_EXCLUDED_FEATURES))
check("and absent from the fusion vector's names",
      not any(n in fusion["feature_names"] for n in V.MODEL_EXCLUDED_FEATURES))

# The densification semantics themselves are unchanged: dense-imputed for the
# forest, None-bearing for XGBoost.
check("the anomaly vector is fully dense", all(v is not None for v in anomaly["values"]))
check("the fusion vector leaves absences as None",
      any(v is None for v in fusion["values"]))
check("the mask marks exactly the absent features",
      anomaly["missing_mask"]
      == [0 if n in sparse else 1 for n in anomaly["feature_names"]])

# The canonical helpers must keep producing the canonical widths. If these move,
# the layer separation has collapsed.
check("extractor.anomaly_input still produces the canonical 46",
      len(F.anomaly_input(sparse)["values"]) == 46)
check("extractor.fusion_input still produces the canonical 48",
      len(F.fusion_input(sparse)["values"]) == 48)


# --- artifact compatibility -------------------------------------------------

section("an artifact is refused unless its recorded view matches")

good = V.view_compatibility("anomaly")
check("view_compatibility carries the schema block",
      good["feature_schema_fingerprint"] == FINGERPRINT and good["feature_count"] == 48)
check("and a model_view block naming 43 features",
      good["model_view"]["feature_count"] == 43
      and len(good["model_view"]["feature_names"]) == 43)
check("a sidecar this build produced is accepted",
      V.is_view_compatible(good, "anomaly"))
check("and accepted without naming the view explicitly",
      V.is_view_compatible(good))

check("a sidecar with no model_view block is REFUSED",
      raises(V.ViewError, V.assert_view_compatible,
             {k: v for k, v in good.items() if k != "model_view"}))

stale = copy.deepcopy(good)
stale["model_view"]["model_view_fingerprint"] = "0" * 64
check("a stale view fingerprint is refused",
      raises(V.ViewError, V.assert_view_compatible, stale))

wrong_count = copy.deepcopy(good)
wrong_count["model_view"]["feature_count"] = 46
check("an artifact trained on the pre-1H 46-feature view is refused",
      raises(V.ViewError, V.assert_view_compatible, wrong_count))

wrong_names = copy.deepcopy(good)
wrong_names["model_view"]["feature_names"] = list(S.ANOMALY_FEATURES)
check("an artifact whose feature list is the canonical view is refused",
      raises(V.ViewError, V.assert_view_compatible, wrong_names))

reordered = copy.deepcopy(good)
reordered["model_view"]["feature_names"] = list(reversed(good["model_view"]["feature_names"]))
check("the same names in a different order are refused",
      raises(V.ViewError, V.assert_view_compatible, reordered))

wrong_view = copy.deepcopy(good)
check("an anomaly artifact is refused where fusion was requested",
      raises(V.ViewError, V.assert_view_compatible, wrong_view, "fusion"))

unknown = copy.deepcopy(good)
unknown["model_view"]["view"] = "not_a_view"
check("an artifact naming an unknown view is refused",
      raises(V.ViewError, V.assert_view_compatible, unknown))

# The schema layer must still be checked; a view block cannot buy past it.
bad_schema = copy.deepcopy(good)
bad_schema["feature_schema_fingerprint"] = "f" * 64
check("a mismatched SCHEMA is still refused even with a valid view block",
      raises(S.SchemaError, V.assert_view_compatible, bad_schema))
check("a missing schema fingerprint is refused",
      raises(S.SchemaError, V.assert_view_compatible,
             {k: v for k, v in good.items() if k != "feature_schema_fingerprint"}))
check("a non-dict sidecar is refused", raises(V.ViewError, V.assert_view_compatible, None))

check("fusion's own sidecar round-trips",
      V.is_view_compatible(V.view_compatibility("fusion"), "fusion"))
check("but fusion's sidecar is refused as an anomaly artifact",
      not V.is_view_compatible(V.view_compatibility("fusion"), "anomaly"))


# --- the artifact loader uses it --------------------------------------------

section("the artifacts loader refuses on view mismatch too")

check("every known artifact stage maps to a view",
      all(n in V.ARTIFACT_VIEWS for n in A.KNOWN_ARTIFACTS),
      str([n for n in A.KNOWN_ARTIFACTS if n not in V.ARTIFACT_VIEWS]))
check("the classifier stage consumes the fusion view",
      V.ARTIFACT_VIEWS["classifier"] == "fusion")
# Phase 2A trained the anomaly stage, so "nothing is loadable" is no longer
# true and was never the property worth asserting. What matters is that the two
# answers agree with each other and with what is on disk: a stage WITH an
# artifact must verify, a stage WITHOUT one must raise, and `is_loadable` must
# never disagree with `verify`.
for stage in A.KNOWN_ARTIFACTS:
    present = A.exists(stage)
    check("%s: is_loadable agrees with verify()" % stage,
          A.is_loadable(stage) is not raises(S.SchemaError, A.verify, stage))
    if present:
        check("%s: a present artifact verifies against this build" % stage,
              A.is_loadable(stage))
    else:
        check("%s: an absent artifact raises rather than returning None" % stage,
              raises(S.SchemaError, A.verify, stage))

check("a stage with no view mapping is refused",
      raises(S.SchemaError, A.verify, "no_such_stage"))
check("every present artifact records the view its stage consumes",
      all(A.sidecar(n).get("model_view", {}).get("view") == V.ARTIFACT_VIEWS[n]
          for n in A.KNOWN_ARTIFACTS if A.exists(n)))


# --- the documented production limitation -----------------------------------

section("the limitation is documented where it will be read")

doc = (V.__doc__ or "").lower()
for phrase in ("not equivalent", "pdf", "provenance", "not model signals"):
    check("views.py documents %r" % phrase, phrase in doc)
check("the exclusion reasons name the production states",
      "unsupported_format" in V.MODEL_EXCLUSION_REASON["ocr_status"]
      and "PDF" in V.MODEL_EXCLUSION_REASON["file_type_ocr_supported"])

dataset_md = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "DATASET.md")
with open(dataset_md, "r", encoding="utf-8") as fh:
    dataset_text = fh.read()
check("DATASET.md records the model-view layer",
      "model view" in dataset_text.lower())
check("DATASET.md records the constant-feature exclusion",
      all(n in dataset_text for n in V.MODEL_EXCLUDED_FEATURES))


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
