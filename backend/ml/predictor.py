from pathlib import Path
import joblib

from backend.features.ml_features import features_to_vector

MODEL_PATH = Path(__file__).resolve().parent / "model.joblib"
_MODEL = None
_LOADED = False


def _get_model():
    """Load the trained model once and keep it in memory for fast API responses."""
    global _MODEL, _LOADED
    if not _LOADED:
        _LOADED = True
        if MODEL_PATH.exists():
            _MODEL = joblib.load(MODEL_PATH)
            # Single-request inference is faster and warning-free on 1 thread
            if hasattr(_MODEL, "n_jobs"):
                _MODEL.n_jobs = 1
    return _MODEL


def predict_phishing_probability(url: str) -> float | None:
    """Return probability between 0.0 and 1.0 that the URL is phishing, or None if no model."""
    model = _get_model()
    if model is None:
        return None
    vector = features_to_vector(url)
    # predict_proba returns [[prob_safe, prob_phishing]]
    prob_phishing = model.predict_proba([vector])[0][1]
    return round(float(prob_phishing), 4)
