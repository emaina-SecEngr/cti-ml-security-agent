import json
import pytest
from src.tools.threat_intel import check_ip_reputation
from src.tools.siem_tools import query_siem
from src.tools.attack_tools import lookup_attack_technique
from src.tools.response_tools import take_endpoint_action


class TestThreatIntelTools:

    def test_known_malicious_ip_high_score(self):
        result = json.loads(check_ip_reputation("185.220.101.45"))
        assert result["malicious_score"] > 80
        assert result["threat_actor"] is not None
        assert "HIGH RISK" in result["risk_level"]

    def test_unknown_ip_zero_score(self):
        result = json.loads(check_ip_reputation("1.2.3.4"))
        assert result["malicious_score"] == 0

    def test_internal_ip_low_score(self):
        result = json.loads(check_ip_reputation("10.0.0.155"))
        assert result["malicious_score"] < 20


class TestSIEMTools:

    def test_siem_returns_events_for_known_ip(self):
        result = json.loads(query_siem("185.220.101.45"))
        assert result["event_count"] > 0

    def test_siem_returns_affected_users(self):
        result = json.loads(query_siem("185.220.101.45"))
        assert "jsmith" in result["affected_users"]

    def test_siem_no_results_unknown_ip(self):
        result = json.loads(query_siem("1.2.3.4"))
        assert result["event_count"] == 0


class TestATTACKTools:

    def test_known_technique_returns_details(self):
        result = json.loads(lookup_attack_technique("T1059.001"))
        assert "PowerShell" in result["name"]
        assert "detection" in result

    def test_unknown_technique_not_found(self):
        result = json.loads(lookup_attack_technique("T9999.999"))
        assert "Not found" in result["status"]


class TestResponseTools:

    def test_isolate_endpoint_succeeds(self):
        result = take_endpoint_action("WKSTN-001", "isolate")
        assert "ISOLATED" in result

    def test_invalid_action_returns_error(self):
        result = take_endpoint_action("WKSTN-001", "badaction")
        assert "ERROR" in result
        