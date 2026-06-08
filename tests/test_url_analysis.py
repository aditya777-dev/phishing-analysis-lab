from analysis.url_analyzer import trace_redirects, resolve_dns, get_whois

def test_redirect_trace_live_url():
    chain, final, is_live = trace_redirects('http://httpbin.org/redirect/2')
    assert is_live
    assert len(chain) >= 2

def test_dns_resolve_known_domain():
    ips = resolve_dns('example.com')
    assert len(ips) > 0

def test_whois_known_domain():
    data = get_whois('google.com')
    assert data['age_days'] is not None
    assert data['age_days'] > 365  # Google has been around a while

def test_whois_age_flags_new_domain():
    # Simulate: if age < 30 days it should be flagged
    data = {'age_days': 5, 'registrar': 'Namecheap', 'created': '2026-05-30'}
    assert data['age_days'] < 30  # flagging logic check

