from backend.features.url_analyzer import analyze_page_signals


def test_official_brand_is_safe():
    score, verdict, _ = analyze_page_signals(
        url="https://accounts.google.com/signin",
        has_password_field=True,
    )
    assert verdict == "safe"
    assert score < 0.35


def test_typosquatted_paypal_with_password_is_phishing():
    score, verdict, reasons = analyze_page_signals(
        url="https://paypa1-login.xyz",
        has_password_field=True,
    )
    assert verdict == "phishing"
    assert score >= 0.70
    assert any("paypal" in r.lower() for r in reasons)


def test_subdomain_deception_is_caught():
    score, verdict, _ = analyze_page_signals(
        url="https://paypal.com.account-verify.xyz/login",
        has_password_field=True,
    )
    assert verdict == "phishing"
    assert score >= 0.70


def test_cross_domain_form_submission():
    score, verdict, _ = analyze_page_signals(
        url="https://random-portal.com/login",
        has_password_field=True,
        form_action_domains=["evil-collector.xyz"],
    )
    assert verdict in {"suspicious", "phishing"}
    assert score >= 0.35


def test_official_subdomain_password_form_is_safe():
    score, verdict, _ = analyze_page_signals(
        url="https://accounts.google.com/signin",
        has_password_field=True,
        form_action_domains=["accounts.google.com"],
    )
    assert verdict == "safe"
    assert score == 0.0


def test_brand_substring_in_unrelated_word_is_safe():
    for safe_url in ("https://www.snapple.com", "https://pineapple-recipes.com"):
        score, verdict, _ = analyze_page_signals(url=safe_url)
        assert verdict == "safe"
        assert score == 0.0


def test_concatenated_brand_phish_is_caught():
    score, verdict, reasons = analyze_page_signals(
        url="https://paypallogin.xyz",
        has_password_field=True,
    )
    assert verdict == "phishing"
    assert score >= 0.70
    assert any("paypal" in r.lower() for r in reasons)


def test_page_title_brand_impersonation_is_caught():
    score, verdict, reasons = analyze_page_signals(
        url="https://bakery-demo-site.com/wp-login",
        has_password_field=True,
        page_title="PayPal: Log in to your account",
    )
    assert verdict == "phishing"
    assert score >= 0.70
    assert any("page title" in r.lower() and "paypal" in r.lower() for r in reasons)


def test_news_article_title_mentioning_brand_is_safe():
    score, verdict, _ = analyze_page_signals(
        url="https://techcrunch.com/apple-news",
        has_password_field=False,
        page_title="Apple announces new MacBook lineup",
    )
    assert verdict == "safe"
    assert score == 0.0
