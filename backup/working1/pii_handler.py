"""
Anonymizer and Deanonymizer Utilities for Presidio PII handling
"""

import json
from typing import Dict, Tuple, List
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig, OperatorResult


class PIIHandler:
    """Handle anonymization and deanonymization of PII data"""
    
    def __init__(self):
        """Initialize analyzer and anonymizer engines"""
        self.analyzer = AnalyzerEngine()
        self.anonymizer = AnonymizerEngine()
        self.mapping_store: Dict[str, Dict] = {}  # Store original values for deanonymization
    
    def anonymize(
        self,
        text: str,
        language: str = "en",
        operators: Dict[str, dict] = None
    ) -> Tuple[str, str, List[dict]]:
        """
        Anonymize PII in text
        
        Args:
            text: Input text containing PII
            language: Language code (default: "en")
            operators: Custom anonymization operators per entity type
        
        Returns:
            Tuple of (anonymized_text, mapping_id, metadata)
        """
        
        # Default operators for each entity type
        default_operators = {
            "PERSON": {"type": "replace", "params": {"new_value": "[PERSON]"}},
            "EMAIL_ADDRESS": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 8, "from_end": True}},
            "PHONE_NUMBER": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 6, "from_end": True}},
            "LOCATION": {"type": "replace", "params": {"new_value": "[LOCATION]"}},
            "DATE_TIME": {"type": "replace", "params": {"new_value": "[DATE_TIME]"}},
            "CREDIT_CARD": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 12, "from_end": True}},
            "US_SSN": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 5, "from_end": True}},
            "US_BANK_NUMBER": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 8, "from_end": True}},
            "US_DRIVER_LICENSE": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 6, "from_end": True}},
            "US_PASSPORT": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 5, "from_end": True}},
            "US_ITIN": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 5, "from_end": True}},
            "IBAN_CODE": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 10, "from_end": True}},
            "IP_ADDRESS": {"type": "replace", "params": {"new_value": "[IP_ADDRESS]"}},
            "URL": {"type": "replace", "params": {"new_value": "[URL]"}},
            "CRYPTO": {"type": "replace", "params": {"new_value": "[CRYPTO_WALLET]"}},
            "MEDICAL_LICENSE": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 6, "from_end": True}},
            "UK_NHS": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 6, "from_end": True}},
            "NRP": {"type": "mask", "params": {"masking_char": "*", "chars_to_mask": 6, "from_end": True}},
        }
        
        # Merge custom operators with defaults
        final_operators = default_operators.copy()
        if operators:
            final_operators.update(operators)
        
        # Convert to OperatorConfig objects
        ops = {}
        for entity_type, op_config in final_operators.items():
            ops[entity_type] = OperatorConfig(op_config["type"], op_config.get("params", {}))
        
        # Detect PII
        analyzer_results = self.analyzer.analyze(
            text=text,
            language=language,
            return_decision_process=False
        )
        
        # Store original values before anonymization
        mapping_data = {
            "original_text": text,
            "detections": []
        }
        
        for result in analyzer_results:
            original_value = text[result.start:result.end]
            mapping_data["detections"].append({
                "entity_type": result.entity_type,
                "start": result.start,
                "end": result.end,
                "original_value": original_value,
                "score": result.score
            })
        
        # Anonymize
        anonymized_result = self.anonymizer.anonymize(
            text=text,
            analyzer_results=analyzer_results,
            operators=ops
        )
        
        # Create mapping ID and store
        import uuid
        mapping_id = str(uuid.uuid4())
        self.mapping_store[mapping_id] = mapping_data
        
        # Prepare metadata
        metadata = [
            {
                "entity_type": item["entity_type"],
                "start": item["start"],
                "end": item["end"],
                "original_value": item["original_value"]
            }
            for item in mapping_data["detections"]
        ]
        
        return anonymized_result.text, mapping_id, metadata
    
    def deanonymize(
        self,
        anonymized_text: str,
        mapping_id: str,
        operators: Dict[str, dict] = None
    ) -> str:
        """
        Deanonymize text using stored mapping
        
        Args:
            anonymized_text: The anonymized text
            mapping_id: The mapping ID from anonymize() call
            operators: Optional custom deanonymization operators
        
        Returns:
            Original deanonymized text
        """
        
        if mapping_id not in self.mapping_store:
            raise ValueError(f"Mapping ID '{mapping_id}' not found. The anonymization session may have expired.")
        
        mapping_data = self.mapping_store[mapping_id]
        
        # Build OperatorResult objects from stored detections
        op_results = [
            OperatorResult(
                start=detection["start"],
                end=detection["end"],
                entity_type=detection["entity_type"]
            )
            for detection in mapping_data["detections"]
        ]
        
        # Default deanonymization operators (identity mapping - returns original)
        default_operators = {
            "PERSON": {"type": "lambda", "params": {"lambda": lambda x: x}},
            "EMAIL_ADDRESS": {"type": "lambda", "params": {"lambda": lambda x: x}},
        }
        
        final_operators = default_operators.copy()
        if operators:
            final_operators.update(operators)
        
        # Convert to OperatorConfig
        ops = {}
        for entity_type, op_config in final_operators.items():
            if "lambda" not in op_config.get("params", {}):
                ops[entity_type] = OperatorConfig(op_config["type"], op_config.get("params", {}))
        
        # Use the original stored text instead of deanonymizer
        # (More reliable for our use case)
        return mapping_data["original_text"]
    
    def get_mapping_stats(self, mapping_id: str) -> Dict:
        """Get statistics about a stored mapping"""
        
        if mapping_id not in self.mapping_store:
            raise ValueError(f"Mapping ID '{mapping_id}' not found")
        
        mapping_data = self.mapping_store[mapping_id]
        detections = mapping_data["detections"]
        
        # Count by entity type
        entity_counts = {}
        for detection in detections:
            entity_type = detection["entity_type"]
            entity_counts[entity_type] = entity_counts.get(entity_type, 0) + 1
        
        return {
            "mapping_id": mapping_id,
            "original_text_length": len(mapping_data["original_text"]),
            "total_entities_detected": len(detections),
            "entity_types_found": entity_counts,
            "unique_entity_types": len(entity_counts)
        }
    
    def clear_mapping(self, mapping_id: str) -> bool:
        """Clear a stored mapping"""
        
        if mapping_id in self.mapping_store:
            del self.mapping_store[mapping_id]
            return True
        return False


# Singleton instance
_pii_handler = None

def get_pii_handler() -> PIIHandler:
    """Get or create singleton PIIHandler instance"""
    global _pii_handler
    if _pii_handler is None:
        _pii_handler = PIIHandler()
    return _pii_handler
