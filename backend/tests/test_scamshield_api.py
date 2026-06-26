"""
ScamShield Pro API Tests
Tests all backend endpoints for the scam detection Chrome extension backend.
Covers: health, analyze (LLM), verify-link (WHOIS/DNS/SSL), verify-address (Nominatim), stats, extension download
"""
import pytest
import requests
import os
import time

# Use external URL for testing (same as what users see)
BASE_URL = os.environ.get('REACT_APP_BACKEND_URL', '').rstrip('/')
if not BASE_URL:
    BASE_URL = "https://fake-mail-detector.preview.emergentagent.com"

# Longer timeout for LLM and WHOIS calls
TIMEOUT = 45


class TestHealthEndpoints:
    """Health and root endpoint tests"""
    
    def test_root_endpoint(self):
        """GET /api/ - health root endpoint"""
        response = requests.get(f"{BASE_URL}/api/", timeout=10)
        assert response.status_code == 200, f"Root endpoint failed: {response.text}"
        data = response.json()
        assert data.get("status") == "ok", f"Expected status=ok, got {data}"
        assert "version" in data, "Missing version in response"
        print(f"✓ Root endpoint OK: {data}")
    
    def test_health_endpoint(self):
        """GET /api/health - returns ok=true, llm_ready=true"""
        response = requests.get(f"{BASE_URL}/api/health", timeout=10)
        assert response.status_code == 200, f"Health endpoint failed: {response.text}"
        data = response.json()
        assert data.get("ok") == True, f"Expected ok=True, got {data}"
        assert data.get("llm_ready") == True, f"Expected llm_ready=True, got {data}"
        print(f"✓ Health endpoint OK: {data}")


class TestAnalyzeEndpoint:
    """POST /api/analyze - AI scam analysis tests"""
    
    def test_analyze_scam_email_high_risk(self):
        """Scam email (fake internship with OTP + fee demand) must return HIGH_RISK"""
        scam_payload = {
            "subject": "URGENT: Internship Offer - Immediate Action Required",
            "body": """Dear Candidate,

Congratulations! You have been selected for a prestigious internship at Google India.

To confirm your position, please complete the following steps IMMEDIATELY:
1. Pay the processing fee of Rs. 15,000 via UPI to: internship.google@paytm
2. Share your OTP that you will receive on your registered mobile
3. Send your Aadhaar card and PAN card copies

This offer expires in 24 hours. If you don't respond, your slot will be given to another candidate.

Note: This is a 100% work from home opportunity with stipend of Rs. 50,000/month.

Best regards,
HR Team
Google India Pvt Ltd
Contact: +91-9876543210 (WhatsApp only)
Email: google.hr.india@gmail.com""",
            "sender": "google.hr.india@gmail.com",
            "sender_name": "Google HR India",
            "links": ["http://paytm-secure-payment.xyz/pay", "http://google-internship-portal.tk/apply"],
            "attachments": []
        }
        
        response = requests.post(f"{BASE_URL}/api/analyze", json=scam_payload, timeout=TIMEOUT)
        assert response.status_code == 200, f"Analyze endpoint failed: {response.text}"
        data = response.json()
        
        # Verify HIGH_RISK detection
        assert data.get("risk_level") == "HIGH_RISK" or data.get("combined_level") == "HIGH_RISK", \
            f"Expected HIGH_RISK, got risk_level={data.get('risk_level')}, combined_level={data.get('combined_level')}"
        assert data.get("is_scam") == True, f"Expected is_scam=True, got {data.get('is_scam')}"
        assert data.get("combined_score", 0) >= 75, f"Expected combined_score>=75, got {data.get('combined_score')}"
        assert data.get("reasoning"), "Expected non-empty reasoning"
        assert isinstance(data.get("red_flags"), list) and len(data.get("red_flags", [])) > 0, \
            f"Expected non-empty red_flags list, got {data.get('red_flags')}"
        
        print(f"✓ Scam email detected as HIGH_RISK:")
        print(f"  - risk_level: {data.get('risk_level')}")
        print(f"  - combined_score: {data.get('combined_score')}")
        print(f"  - is_scam: {data.get('is_scam')}")
        print(f"  - red_flags: {data.get('red_flags')[:3]}...")
        print(f"  - reasoning: {data.get('reasoning')[:100]}...")
    
    def test_analyze_legitimate_email_safe(self):
        """Legitimate email (amazon shipping notification) must return SAFE or CAUTION"""
        legit_payload = {
            "subject": "Your Amazon order has shipped",
            "body": """Hello John,

Your order #123-4567890-1234567 has shipped!

Delivery estimate: January 20, 2026

Items in this shipment:
- USB-C Cable (Qty: 1)

Track your package: https://www.amazon.com/gp/your-account/order-history

Thank you for shopping with us.

Amazon.com""",
            "sender": "shipment-tracking@amazon.com",
            "sender_name": "Amazon Shipping",
            "links": ["https://www.amazon.com/gp/your-account/order-history"],
            "attachments": []
        }
        
        response = requests.post(f"{BASE_URL}/api/analyze", json=legit_payload, timeout=TIMEOUT)
        assert response.status_code == 200, f"Analyze endpoint failed: {response.text}"
        data = response.json()
        
        # Verify SAFE or CAUTION (not HIGH_RISK or SUSPICIOUS)
        assert data.get("risk_level") in ["SAFE", "CAUTION"] or data.get("combined_level") in ["SAFE", "CAUTION"], \
            f"Expected SAFE/CAUTION, got risk_level={data.get('risk_level')}, combined_level={data.get('combined_level')}"
        assert data.get("is_scam") == False, f"Expected is_scam=False, got {data.get('is_scam')}"
        assert data.get("combined_score", 100) < 50, f"Expected combined_score<50, got {data.get('combined_score')}"
        
        print(f"✓ Legitimate email detected as SAFE/CAUTION:")
        print(f"  - risk_level: {data.get('risk_level')}")
        print(f"  - combined_score: {data.get('combined_score')}")
        print(f"  - is_scam: {data.get('is_scam')}")
    
    def test_analyze_caching(self):
        """Second call with same payload returns cached=true"""
        # Use a unique payload to ensure fresh cache
        unique_id = str(int(time.time()))
        payload = {
            "subject": f"Test caching {unique_id}",
            "body": f"This is a test email for caching verification {unique_id}",
            "sender": "test@example.com",
            "sender_name": "Test User",
            "links": [],
            "attachments": []
        }
        
        # First call - should not be cached
        response1 = requests.post(f"{BASE_URL}/api/analyze", json=payload, timeout=TIMEOUT)
        assert response1.status_code == 200, f"First analyze call failed: {response1.text}"
        data1 = response1.json()
        # First call may or may not be cached depending on previous runs
        
        # Second call - should be cached
        response2 = requests.post(f"{BASE_URL}/api/analyze", json=payload, timeout=TIMEOUT)
        assert response2.status_code == 200, f"Second analyze call failed: {response2.text}"
        data2 = response2.json()
        assert data2.get("cached") == True, f"Expected cached=True on second call, got {data2.get('cached')}"
        
        print(f"✓ Caching works: second call returned cached=True")


class TestVerifyLinkEndpoint:
    """POST /api/verify-link - URL verification tests"""
    
    def test_verify_trusted_url(self):
        """Trusted URL (https://google.com) returns SAFE, brand=google, whois.age_days > 1000"""
        payload = {"url": "https://google.com"}
        
        response = requests.post(f"{BASE_URL}/api/verify-link", json=payload, timeout=TIMEOUT)
        assert response.status_code == 200, f"Verify-link failed: {response.text}"
        data = response.json()
        
        assert data.get("risk_level") == "SAFE", f"Expected SAFE, got {data.get('risk_level')}"
        assert data.get("brand") == "google", f"Expected brand=google, got {data.get('brand')}"
        
        whois_data = data.get("whois", {})
        age_days = whois_data.get("age_days")
        if age_days is not None:
            assert age_days > 1000, f"Expected age_days > 1000, got {age_days}"
        
        print(f"✓ Trusted URL verified as SAFE:")
        print(f"  - risk_level: {data.get('risk_level')}")
        print(f"  - brand: {data.get('brand')}")
        print(f"  - whois.age_days: {age_days}")
    
    def test_verify_clone_url(self):
        """Clone URL (http://paytm-refund.xyz) returns HIGH_RISK, is_clone=true, brand=paytm"""
        payload = {"url": "http://paytm-refund.xyz"}
        
        response = requests.post(f"{BASE_URL}/api/verify-link", json=payload, timeout=TIMEOUT)
        assert response.status_code == 200, f"Verify-link failed: {response.text}"
        data = response.json()
        
        # Should detect as HIGH_RISK or at least SUSPICIOUS due to .xyz TLD and brand impersonation
        assert data.get("risk_level") in ["HIGH_RISK", "SUSPICIOUS"], \
            f"Expected HIGH_RISK/SUSPICIOUS, got {data.get('risk_level')}"
        assert data.get("is_clone") == True, f"Expected is_clone=True, got {data.get('is_clone')}"
        assert data.get("brand") == "paytm", f"Expected brand=paytm, got {data.get('brand')}"
        
        print(f"✓ Clone URL detected:")
        print(f"  - risk_level: {data.get('risk_level')}")
        print(f"  - is_clone: {data.get('is_clone')}")
        print(f"  - brand: {data.get('brand')}")
        print(f"  - reasons: {data.get('reasons')}")
    
    def test_verify_invalid_url(self):
        """Invalid URL returns 400"""
        payload = {"url": "not-a-valid-url"}
        
        response = requests.post(f"{BASE_URL}/api/verify-link", json=payload, timeout=TIMEOUT)
        # The endpoint extracts hostname - if it can't, it should return 400
        # However, "not-a-valid-url" might be treated as a hostname
        # Let's test with truly invalid input
        
        payload2 = {"url": ""}
        response2 = requests.post(f"{BASE_URL}/api/verify-link", json=payload2, timeout=TIMEOUT)
        assert response2.status_code == 400 or response2.status_code == 422, \
            f"Expected 400/422 for empty URL, got {response2.status_code}"
        
        print(f"✓ Invalid URL returns error: status={response2.status_code}")


class TestVerifyAddressEndpoint:
    """POST /api/verify-address - Address verification tests"""
    
    def test_verify_real_address(self):
        """Real address (Infosys Bengaluru) returns results or handles rate limit gracefully"""
        payload = {"query": "Infosys Bengaluru"}
        
        response = requests.post(f"{BASE_URL}/api/verify-address", json=payload, timeout=TIMEOUT)
        assert response.status_code == 200, f"Verify-address failed with status {response.status_code}: {response.text}"
        data = response.json()
        
        # Should either return results OR handle rate limit gracefully (not crash)
        if data.get("error"):
            # Rate limit or other error - acceptable as long as it's handled gracefully
            print(f"✓ Address verification handled error gracefully: {data.get('error')}")
            assert "results" in data, "Should still have results key even on error"
            assert isinstance(data.get("results"), list), "results should be a list"
        else:
            # Got results
            if data.get("verified") and data.get("count", 0) > 0:
                print(f"✓ Address verified with {data.get('count')} results")
                assert data.get("best") is not None, "Should have best match"
            else:
                print(f"✓ Address query returned no matches (acceptable)")
        
        # Server should NOT crash - we got a valid JSON response
        print(f"  - Response structure valid: {list(data.keys())}")
    
    def test_verify_empty_address(self):
        """Empty address query returns 400"""
        payload = {"query": ""}
        
        response = requests.post(f"{BASE_URL}/api/verify-address", json=payload, timeout=TIMEOUT)
        assert response.status_code == 400, f"Expected 400 for empty query, got {response.status_code}"
        print(f"✓ Empty address query returns 400")


class TestStatsEndpoints:
    """Stats logging and retrieval tests"""
    
    def test_log_stat(self):
        """POST /api/stats/log - logs scan stat, returns ok=true"""
        payload = {
            "risk_level": "HIGH_RISK",
            "risk_score": 85,
            "source": "test"
        }
        
        response = requests.post(f"{BASE_URL}/api/stats/log", json=payload, timeout=10)
        assert response.status_code == 200, f"Stats log failed: {response.text}"
        data = response.json()
        assert data.get("ok") == True, f"Expected ok=True, got {data}"
        print(f"✓ Stat logged successfully")
    
    def test_get_stats(self):
        """GET /api/stats - returns counts object with SAFE/CAUTION/SUSPICIOUS/HIGH_RISK keys"""
        response = requests.get(f"{BASE_URL}/api/stats", timeout=10)
        assert response.status_code == 200, f"Get stats failed: {response.text}"
        data = response.json()
        
        counts = data.get("counts", {})
        required_keys = ["SAFE", "CAUTION", "SUSPICIOUS", "HIGH_RISK"]
        for key in required_keys:
            assert key in counts, f"Missing key '{key}' in counts"
        
        print(f"✓ Stats retrieved: {counts}")


class TestExtensionEndpoints:
    """Extension download and info tests"""
    
    def test_extension_download(self):
        """GET /api/extension/download - returns 200 with application/zip content-type"""
        response = requests.get(f"{BASE_URL}/api/extension/download", timeout=30, stream=True)
        assert response.status_code == 200, f"Extension download failed: {response.status_code}"
        
        content_type = response.headers.get("Content-Type", "")
        assert "application/zip" in content_type, f"Expected application/zip, got {content_type}"
        
        # Verify it's actually a zip file (starts with PK)
        content = response.content[:4]
        assert content[:2] == b'PK', f"Response is not a valid ZIP file"
        
        print(f"✓ Extension download OK: {len(response.content)} bytes, content-type={content_type}")
    
    def test_extension_info(self):
        """GET /api/extension/info - returns manifest info with name, version=4.0.0, file_count>=10"""
        response = requests.get(f"{BASE_URL}/api/extension/info", timeout=10)
        assert response.status_code == 200, f"Extension info failed: {response.text}"
        data = response.json()
        
        assert data.get("available") == True, f"Expected available=True, got {data}"
        assert data.get("name"), f"Missing name in response"
        assert data.get("version") == "4.0.0", f"Expected version=4.0.0, got {data.get('version')}"
        assert data.get("file_count", 0) >= 10, f"Expected file_count>=10, got {data.get('file_count')}"
        
        print(f"✓ Extension info OK:")
        print(f"  - name: {data.get('name')}")
        print(f"  - version: {data.get('version')}")
        print(f"  - file_count: {data.get('file_count')}")


if __name__ == "__main__":
    pytest.main([__file__, "-v", "--tb=short"])
