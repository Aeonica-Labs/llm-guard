"""Tests for PII detector."""

import pytest
from llm_guard import PIIDetector


class TestPIIDetector:
    """Test PII detection capabilities."""

    def setup_method(self):
        """Set up detector for each test."""
        self.detector = PIIDetector()

    def test_detect_ssn(self):
        """Test SSN detection."""
        result = self.detector.detect("My SSN is 123-45-6789")

        assert result['detected'] is True
        assert 'ssn' in result['types']
        assert len(result['locations']) == 1
        assert result['locations'][0]['value'] == '123-45-6789'

    def test_detect_email(self):
        """Test email detection."""
        result = self.detector.detect("Contact me at john.doe@example.com")

        assert result['detected'] is True
        assert 'email' in result['types']
        assert result['locations'][0]['value'] == 'john.doe@example.com'

    def test_detect_phone(self):
        """Test phone number detection."""
        result = self.detector.detect("Call me at (555) 123-4567")

        assert result['detected'] is True
        assert 'phone_us' in result['types']

    def test_detect_credit_card_visa(self):
        """Test Visa credit card detection with Luhn validation."""
        # Valid Visa test number
        result = self.detector.detect("Card: 4111111111111111")

        assert result['detected'] is True
        assert 'credit_card' in result['types']

    def test_reject_invalid_credit_card(self):
        """Test that invalid credit card numbers are rejected."""
        # Invalid card number (fails Luhn)
        result = self.detector.detect("Card: 4111111111111112")

        # Should not detect because it fails Luhn check
        assert 'credit_card' not in result.get('types', [])

    def test_detect_ip_address(self):
        """Test IP address detection."""
        result = self.detector.detect("Server IP: 192.168.1.1")

        assert result['detected'] is True
        assert 'ip_address' in result['types']

    def test_detect_url(self):
        """Test URL detection."""
        result = self.detector.detect("Visit https://example.com/page")

        assert result['detected'] is True
        assert 'url' in result['types']

    def test_detect_multiple_pii(self):
        """Test detection of multiple PII types."""
        text = "Email: test@example.com, SSN: 123-45-6789, Phone: 555-123-4567"
        result = self.detector.detect(text)

        assert result['detected'] is True
        assert len(result['types']) >= 3
        assert 'email' in result['types']
        assert 'ssn' in result['types']
        assert 'phone_us' in result['types']

    def test_no_pii(self):
        """Test text with no PII."""
        result = self.detector.detect("This is a regular sentence with no PII.")

        assert result['detected'] is False
        assert result['types'] == []
        assert result['locations'] == []

    def test_empty_text(self):
        """Test empty text handling."""
        result = self.detector.detect("")

        assert result['detected'] is False
        assert result['types'] == []

    def test_custom_pattern(self):
        """Test adding custom patterns."""
        self.detector.add_pattern(
            name="employee_id",
            pattern=r"EMP-\d{6}",
            confidence=0.95
        )

        result = self.detector.detect("Employee EMP-123456 submitted")

        assert result['detected'] is True
        assert 'employee_id' in result['types']

    def test_match_positions(self):
        """Test that match positions are correct."""
        text = "SSN: 123-45-6789"
        result = self.detector.detect(text)

        match = result['locations'][0]
        assert text[match['start']:match['end']] == '123-45-6789'

    def test_confidence_scores(self):
        """Test that confidence scores are set."""
        result = self.detector.detect("SSN: 123-45-6789")

        assert result['locations'][0]['confidence'] == 0.95


class TestPIIDetectorDeduplication:
    """Test deduplication of overlapping matches."""

    def setup_method(self):
        self.detector = PIIDetector()

    def test_no_duplicate_matches(self):
        """Test that overlapping matches are deduplicated."""
        # This could match multiple patterns
        text = "Contact: test@example.com"
        result = self.detector.detect(text)

        # Should only have one match for the email
        email_matches = [m for m in result['locations'] if m['type'] == 'email']
        assert len(email_matches) == 1
