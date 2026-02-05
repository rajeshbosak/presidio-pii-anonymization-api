from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, field_validator
from typing import Dict, Optional
from uuid import uuid4
from datetime import datetime, timedelta
import logging

from presidio_analyzer import AnalyzerEngine, PatternRecognizer, Pattern
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

# -------------------- APP SETUP --------------------

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Policy Driven PII Anonymization API", version="6.0")

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

# -------------------- ADD CUSTOM RECOGNIZERS --------------------

custom_patterns = [
    ("US_SSN", r"\b\d{3}-\d{2}-\d{4}\b"),
    ("US_PASSPORT", r"\b[A-Z]\d{8}\b"),
    ("US_DRIVER_LICENSE", r"\bDL-[A-Z]{2}-\d{6,8}\b"),
    ("US_BANK_NUMBER", r"\b\d{8,12}\b"),
    ("IBAN_CODE", r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"),
    ("CRYPTO", r"\b0x[a-fA-F0-9]{40}\b|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b"),
    ("MEDICAL_LICENSE", r"\bLIC-\d{6,10}-[A-Z]{2}\b"),
    ("UK_NHS", r"\b\d{3}\s\d{3}\s\d{4}\b"),
    ("NRP", r"\bNRP-\d{3}-\d{3}-\d{4}\b"),
]

for name, regex in custom_patterns:
    pattern = Pattern(name=f"{name}_pattern", regex=regex, score=0.85)
    recognizer = PatternRecognizer(supported_entity=name, patterns=[pattern])
    analyzer.registry.add_recognizer(recognizer)

# -------------------- STORAGE --------------------

anonymization_store: Dict[str, Dict] = {}
MAPPING_TTL_MINUTES = 30

# -------------------- MODELS --------------------

class AnonymizeRequest(BaseModel):
    text: str
    language: str = "en"
    pii_policy: Optional[Dict[str, Dict]] = None

    @field_validator("text")
    @classmethod
    def validate_text(cls, v: str):
        if not v.strip():
            raise ValueError("Text cannot be empty")
        return v


class AnonymizeResponse(BaseModel):
    anonymized_text: str
    mapping_id: str


class DeanonymizeRequest(BaseModel):
    text: str
    mapping_id: str

class PreviewMaskResponse(BaseModel):
    masked_text: str


class DeanonymizeResponse(BaseModel):
    deanonymized_text: str

# -------------------- CLEANUP --------------------

def cleanup_mappings():
    now = datetime.utcnow()
    expired = [
        k for k, v in anonymization_store.items()
        if now - v["created_at"] > timedelta(minutes=MAPPING_TTL_MINUTES)
    ]
    for k in expired:
        del anonymization_store[k]

# -------------------- ANONYMIZE --------------------

@app.post("/anonymize", response_model=AnonymizeResponse)
async def anonymize_data(request: AnonymizeRequest, background_tasks: BackgroundTasks):
    try:
        detections = analyzer.analyze(text=request.text, language=request.language)

        operators = {}
        mapping = {}

        for i, det in enumerate(detections):
            placeholder = f"__PII_{i}__"
            original_value = request.text[det.start:det.end]

            mapping[placeholder] = {
                "original": original_value,
                "entity_type": det.entity_type,
                "policy": request.pii_policy.get(det.entity_type) if request.pii_policy else None
            }

            operators[f"__INDEX_{i}__"] = OperatorConfig("replace", {"new_value": placeholder})

        # Assign unique operator keys
        custom_results = []
        for i, det in enumerate(detections):
            det.entity_type = f"__INDEX_{i}__"
            custom_results.append(det)

        result = anonymizer.anonymize(
            text=request.text,
            analyzer_results=custom_results,
            operators=operators,
        )

        mapping_id = str(uuid4())
        anonymization_store[mapping_id] = {
            "mapping": mapping,
            "created_at": datetime.utcnow()
        }

        background_tasks.add_task(cleanup_mappings)

        return {
            "anonymized_text": result.text,
            "mapping_id": mapping_id
        }

    except Exception as e:
        logger.error(f"Anonymization failed: {e}")
        raise HTTPException(status_code=500, detail="Anonymization failed")

# -------------------- DEANONYMIZE --------------------

@app.post("/deanonymize", response_model=DeanonymizeResponse)
async def deanonymize_data(request: DeanonymizeRequest):
    entry = anonymization_store.get(request.mapping_id)
    if not entry:
        raise HTTPException(status_code=404, detail="Mapping not found")

    if datetime.utcnow() - entry["created_at"] > timedelta(minutes=MAPPING_TTL_MINUTES):
        del anonymization_store[request.mapping_id]
        raise HTTPException(status_code=410, detail="Mapping expired")

    text = request.text
    mapping = entry["mapping"]

    for placeholder, info in mapping.items():
        text = text.replace(placeholder, info["original"])

    return {"deanonymized_text": text}




@app.post("/preview-mask", response_model=PreviewMaskResponse)
async def preview_mask(request: AnonymizeRequest):
    try:
        detections = analyzer.analyze(text=request.text, language=request.language)

        operators = {}

        for det in detections:
            entity_type = det.entity_type

            # Use client policy if provided
            if request.pii_policy and entity_type in request.pii_policy:
                policy = request.pii_policy[entity_type]
                op_type = policy.get("type", "replace")
                params = policy.get("params", {})
            else:
                # Default fallback behavior
                op_type = "replace"
                params = {"new_value": f"[{entity_type}]"}

            operators[entity_type] = OperatorConfig(op_type, params)

        result = anonymizer.anonymize(
            text=request.text,
            analyzer_results=detections,
            operators=operators,
        )

        return {"masked_text": result.text}

    except Exception as e:
        logger.error(f"Preview masking failed: {e}")
        raise HTTPException(status_code=500, detail="Preview masking failed")
