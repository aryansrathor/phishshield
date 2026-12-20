from urllib.parse import urlparse
from fastapi import FastAPI
from pydantic import BaseModel, Field

from backend.features.url_analyzer import (
    analyze_page_signals,
    is_local_host,
    is_official_domain,
)
from backend.ml.predictor import predict_phishing_probability

app = FastAPI(title="PhishShield API", version="0.2.0")


class AnalyzeRequest(BaseModel):
    url: str = Field(..., max_length=2048)
    page_title: str | None = Field(default=None, max_length=512)
    has_password_field: bool = False
    form_action_domains: list[str] = Field(default_factory=list, max_length=50)


class AnalyzeResponse(BaseModel):
    risk_score: float
    verdict: str
    reasons: list[str]


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze_page(payload: AnalyzeRequest):
    rule_score, _, reasons = analyze_page_signals(
        url=payload.url,
        has_password_field=payload.has_password_field,
        form_action_domains=payload.form_action_domains,
        page_title=payload.page_title,
    )

    normalized = payload.url if "://" in payload.url else f"http://{payload.url}"
    host = (urlparse(normalized).hostname or "").lower()

    # If rules found zero risk on a verified brand domain or local dev server, trust it
    if rule_score == 0.0 and is_official_domain(payload.url):
        return AnalyzeResponse(
            risk_score=0.0,
            verdict="safe",
            reasons=["Verified official brand domain"],
        )

    if rule_score == 0.0 and is_local_host(host):
        return AnalyzeResponse(
            risk_score=0.0,
            verdict="safe",
            reasons=["Local development host with no suspicious form behavior"],
        )

    ml_prob = predict_phishing_probability(payload.url)

    if ml_prob is not None:
        final_score = round(min(max(rule_score, 0.4 * rule_score + 0.6 * ml_prob), 1.0), 2)
        reasons = [r for r in reasons if not r.startswith("No suspicious")]
        reasons.append(f"ML model phishing probability: {ml_prob:.0%}")
    else:
        final_score = rule_score

    if final_score >= 0.70:
        verdict = "phishing"
    elif final_score >= 0.35:
        verdict = "suspicious"
    else:
        verdict = "safe"

    return AnalyzeResponse(
        risk_score=final_score,
        verdict=verdict,
        reasons=reasons,
    )