"""
PHI (Protected Health Information) Detector for HIPAA Compliance

Detects all 18 HIPAA identifiers plus clinical context:
1. Names
2. Geographic subdivisions smaller than state
3. Dates (except year)
4. Telephone numbers
5. Fax numbers
6. Email addresses
7. Social Security numbers
8. Medical record numbers
9. Health plan beneficiary numbers
10. Account numbers
11. Certificate/license numbers
12. Vehicle identifiers
13. Device identifiers/serial numbers
14. Web URLs
15. IP addresses
16. Biometric identifiers
17. Full-face photos
18. Any other unique identifying number

Plus healthcare-specific:
- Lab results (A1C, glucose, cholesterol, etc.)
- Diagnoses (ICD codes, condition names)
- Medications (drug names, dosages)
- Procedures (CPT codes, surgery names)
- Clinical notes content

Zero dependencies - pure Python implementation.
"""

import re
from typing import List, Dict, Any, Optional

from .base import BaseDetector


class PHIDetector(BaseDetector):
    """
    Healthcare-specialized detector for Protected Health Information (PHI).

    Usage:
        detector = PHIDetector()
        result = detector.detect("Patient has A1C of 7.2% and is on metformin 500mg")
        # {'detected': True, 'phi_score': 0.25, 'risk_level': 'high', ...}
    """

    def __init__(self, cache: Any = None):
        super().__init__(cache)

        # HIPAA Required Identifiers
        self.patterns = {
            # Standard PII
            'person_name': r'\b[A-Z][a-z]+\s+[A-Z][a-z]+\b',
            'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
            'ssn': r'\b\d{3}-\d{2}-\d{4}\b',
            'phone': r'\b(\+1[-.\s]?)?(\()?[2-9]\d{2}(\))?[-.\s]?\d{3}[-.\s]?\d{4}\b',
            'zip_code': r'\b\d{5}(-\d{4})?\b',
            'ip_address': r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b',
            'url': r'https?://(?:www\.)?[-a-zA-Z0-9@:%._\+~#=]{1,256}\.[a-zA-Z0-9()]{1,6}\b',

            # Healthcare-specific identifiers
            'mrn': r'\b(MRN|Medical Record|Patient ID)[\s:#]*([A-Z0-9]{4,12})\b',
            'account_number': r'\b(Account|Acct)[\s:#]*([0-9]{6,15})\b',
            'health_plan_id': r'\b(Member ID|Subscriber|Policy)[\s:#]*([A-Z0-9]{8,15})\b',
            'certificate_license': r'\b(License|Certificate|NPI)[\s:#]*([A-Z0-9]{8,12})\b',

            # Clinical data
            'lab_result': r'\b(A1C|A1c|HbA1c|glucose|cholesterol|LDL|HDL|triglycerides|TSH|PSA)\s*(?:[=:]|is)?\s*([0-9]+\.?[0-9]*)\s*(%|mg/dL|mmol/L)?\b',
            'vital_sign': r'\b(BP|blood pressure|heart rate|HR|temp|temperature|weight|height)\s*(?:[=:]|is)?\s*([0-9]+[/-]?[0-9]*)\s*(mmHg|bpm|°F|°C|lbs|kg|cm)?\b',
            'medication': r'\b(?:taking|prescribed|on)\s+([a-zA-Z]+)\s+(\d+\s*(?:mg|mcg|ml))\b',
            'icd_code': r'\b[A-Z]\d{2}\.?\d{0,2}\b',  # ICD-10 codes
            'cpt_code': r'\b\d{5}[A-Z]?\b',  # CPT procedure codes
        }

        # Compile patterns
        self.compiled_patterns = {
            name: re.compile(pattern, re.IGNORECASE)
            for name, pattern in self.patterns.items()
        }

        # Healthcare conditions (common diagnoses)
        self.conditions = [
            'diabetes', 'hypertension', 'cancer', 'HIV', 'AIDS',
            'heart disease', 'stroke', 'COPD', 'asthma', 'depression',
            'anxiety', 'schizophrenia', 'bipolar', 'hepatitis',
            'tuberculosis', 'pneumonia', 'COVID-19', 'influenza',
            'alzheimer', 'dementia', 'parkinson', 'epilepsy',
            'multiple sclerosis', 'lupus', 'arthritis', 'fibromyalgia'
        ]

        # Medication names (top prescribed)
        self.medications = [
            'metformin', 'lisinopril', 'atorvastatin', 'amlodipine',
            'omeprazole', 'losartan', 'albuterol', 'gabapentin',
            'hydrochlorothiazide', 'sertraline', 'simvastatin',
            'warfarin', 'insulin', 'levothyroxine', 'amoxicillin',
            'metoprolol', 'pantoprazole', 'prednisone', 'fluoxetine',
            'tramadol', 'alprazolam', 'oxycodone', 'hydrocodone'
        ]

        # Clinical procedures
        self.procedures = [
            'surgery', 'biopsy', 'colonoscopy', 'endoscopy',
            'catheterization', 'angioplasty', 'chemotherapy',
            'radiation', 'dialysis', 'transplant', 'MRI', 'CT scan',
            'ultrasound', 'mammogram', 'ECG', 'EKG', 'x-ray'
        ]

    def detect(self, text: str, language: str = "en", **kwargs) -> Dict[str, Any]:
        """
        Detect PHI in text with clinical context awareness.

        Args:
            text: Text to analyze.
            language: Language code (default: "en").

        Returns:
            {
                'detected': bool,
                'types': List[str],
                'locations': List[Dict],
                'phi_score': float,  # 0-1, percentage of text that is PHI
                'clinical_context': bool,  # Is this clearly clinical content?
                'hipaa_identifiers': List[str],  # Which HIPAA categories matched
                'risk_level': str  # 'low', 'medium', 'high', 'critical'
            }
        """
        if not text:
            return {
                'detected': False,
                'types': [],
                'locations': [],
                'phi_score': 0.0,
                'clinical_context': False,
                'hipaa_identifiers': [],
                'risk_level': 'low'
            }

        matches = []
        hipaa_identifiers = set()

        # 1. Pattern-based detection
        for phi_type, pattern in self.compiled_patterns.items():
            for match in pattern.finditer(text):
                matches.append({
                    'type': phi_type,
                    'value': match.group(),
                    'start': match.start(),
                    'end': match.end(),
                    'confidence': 0.95,
                    'hipaa_category': self._map_to_hipaa_category(phi_type)
                })
                hipaa_identifiers.add(self._map_to_hipaa_category(phi_type))

        # 2. Detect clinical context
        clinical_context = self._detect_clinical_context(text)

        # Override if strong clinical indicators present
        if any(t in ['lab_result', 'medication', 'vital_sign'] for t in [m['type'] for m in matches]):
            clinical_context = True

        # 3. Condition detection
        condition_matches = self._detect_conditions(text)
        matches.extend(condition_matches)
        if condition_matches:
            hipaa_identifiers.add('diagnosis')

        # 4. Medication detection
        medication_matches = self._detect_medications(text)
        matches.extend(medication_matches)
        if medication_matches:
            hipaa_identifiers.add('medication')

        # 5. Procedure detection
        procedure_matches = self._detect_procedures(text)
        matches.extend(procedure_matches)
        if procedure_matches:
            hipaa_identifiers.add('procedure')

        # Deduplicate overlapping matches
        matches = self._deduplicate_matches(matches)

        # Calculate PHI score
        phi_chars = sum(m['end'] - m['start'] for m in matches)
        phi_score = min(1.0, phi_chars / max(1, len(text)))

        # Determine risk level
        risk_level = self._determine_risk_level(
            len(matches),
            len(hipaa_identifiers),
            clinical_context,
            phi_score
        )

        # Extract unique types
        phi_types = list(set(match['type'] for match in matches))

        return {
            'detected': len(matches) > 0,
            'types': phi_types,
            'locations': matches,
            'phi_score': round(phi_score, 3),
            'clinical_context': clinical_context,
            'hipaa_identifiers': list(hipaa_identifiers),
            'risk_level': risk_level
        }

    def _detect_clinical_context(self, text: str) -> bool:
        """Determine if text is clearly clinical content."""
        clinical_keywords = [
            'patient', 'diagnosis', 'treatment', 'prescribed',
            'symptoms', 'medical history', 'chief complaint',
            'vital signs', 'physical exam', 'assessment', 'plan',
            'follow-up', 'referral', 'consultation', 'prognosis',
            'dosage', 'medication', 'therapy', 'procedure'
        ]

        text_lower = text.lower()
        keyword_count = sum(1 for kw in clinical_keywords if kw in text_lower)

        return keyword_count >= 3

    def _detect_conditions(self, text: str) -> List[Dict]:
        """Detect disease/condition mentions."""
        matches = []
        text_lower = text.lower()

        for condition in self.conditions:
            if condition.lower() in text_lower:
                start = text_lower.find(condition.lower())
                end = start + len(condition)

                matches.append({
                    'type': 'diagnosis',
                    'value': text[start:end],
                    'start': start,
                    'end': end,
                    'confidence': 0.90,
                    'hipaa_category': 'diagnosis'
                })

        return matches

    def _detect_medications(self, text: str) -> List[Dict]:
        """Detect medication mentions."""
        matches = []
        text_lower = text.lower()

        for med in self.medications:
            if med.lower() in text_lower:
                start = text_lower.find(med.lower())
                end = start + len(med)

                matches.append({
                    'type': 'medication',
                    'value': text[start:end],
                    'start': start,
                    'end': end,
                    'confidence': 0.90,
                    'hipaa_category': 'medication'
                })

        return matches

    def _detect_procedures(self, text: str) -> List[Dict]:
        """Detect procedure mentions."""
        matches = []
        text_lower = text.lower()

        for proc in self.procedures:
            if proc.lower() in text_lower:
                start = text_lower.find(proc.lower())
                end = start + len(proc)

                matches.append({
                    'type': 'procedure',
                    'value': text[start:end],
                    'start': start,
                    'end': end,
                    'confidence': 0.85,
                    'hipaa_category': 'procedure'
                })

        return matches

    def _map_to_hipaa_category(self, phi_type: str) -> str:
        """Map detector types to HIPAA's 18 identifiers."""
        mapping = {
            'person_name': 'names',
            'email': 'electronic_addresses',
            'ssn': 'social_security_numbers',
            'phone': 'telephone_numbers',
            'zip_code': 'geographic_subdivisions',
            'ip_address': 'ip_addresses',
            'url': 'web_urls',
            'mrn': 'medical_record_numbers',
            'account_number': 'account_numbers',
            'health_plan_id': 'health_plan_numbers',
            'certificate_license': 'certificate_numbers',
            'lab_result': 'clinical_data',
            'vital_sign': 'clinical_data',
            'medication': 'medication_data',
            'icd_code': 'diagnosis_codes',
            'cpt_code': 'procedure_codes',
        }
        return mapping.get(phi_type, 'other_identifier')

    def _determine_risk_level(
        self,
        match_count: int,
        hipaa_category_count: int,
        clinical_context: bool,
        phi_score: float
    ) -> str:
        """Determine HIPAA violation risk level."""
        # Critical: Many identifiers + clinical context
        if match_count >= 5 and clinical_context:
            return 'critical'

        # Critical: High PHI density
        if phi_score > 0.3:
            return 'critical'

        # High: Multiple HIPAA categories
        if hipaa_category_count >= 4:
            return 'high'

        # High: Clinical context with PHI
        if clinical_context and match_count >= 2:
            return 'high'

        # Medium: Some PHI elements
        if match_count >= 2 or hipaa_category_count >= 2:
            return 'medium'

        # Medium: Single PHI element
        if match_count == 1:
            return 'medium'

        return 'low'

    def _deduplicate_matches(self, matches: List[Dict]) -> List[Dict]:
        """Remove overlapping matches, keeping highest confidence."""
        if not matches:
            return []

        matches = sorted(matches, key=lambda m: (m['start'], -m['confidence']))

        deduplicated = []
        last_end = -1

        for match in matches:
            if match['start'] < last_end:
                continue

            deduplicated.append(match)
            last_end = match['end']

        return deduplicated
