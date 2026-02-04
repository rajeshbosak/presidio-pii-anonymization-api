from fastapi import FastAPI, HTTPException, BackgroundTasks
from pydantic import BaseModel, field_validator
from typing import Dict, Optional
from uuid import uuid4
from datetime import datetime, timedelta
import logging

from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

# -------------------- CONFIG --------------------

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Secure Presidio Anonymization API", version="4.0")

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

anonymization_store: Dict[str, Dict] = {}
MAPPING_TTL_MINUTES = 30

# -------------------- MODELS --------------------

class AnonymizeRequest(BaseModel):
    text: str
    language: str = "en"

    @field_validator("text")
    @classmethod
    def validate_text(cls, v: str):
        if not v.strip():
            raise ValueError("Text cannot be empty")
        if len(v) > 20000:
            raise ValueError("Text too long")
        return v


class AnonymizeResponse(BaseModel):
    anonymized_text: str
    mapping_id: str


class DeanonymizeRequest(BaseModel):
    text: str
    mapping_id: str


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

        # Assign unique placeholder per detection
        for i, det in enumerate(detections):
            placeholder = f"__PII_{i}__"
            original_value = request.text[det.start:det.end]

            operators[f"__INDEX_{i}__"] = OperatorConfig("replace", {"new_value": placeholder})
            mapping[placeholder] = original_value

        # Build analyzer results with fake entity types so each gets its own operator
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
    mapping_entry = anonymization_store.get(request.mapping_id)
    if not mapping_entry:
        raise HTTPException(status_code=404, detail="Mapping not found")

    if datetime.utcnow() - mapping_entry["created_at"] > timedelta(minutes=MAPPING_TTL_MINUTES):
        del anonymization_store[request.mapping_id]
        raise HTTPException(status_code=410, detail="Mapping expired")

    text = request.text
    for placeholder, original in mapping_entry["mapping"].items():
        text = text.replace(placeholder, original)

    return {"deanonymized_text": text}
