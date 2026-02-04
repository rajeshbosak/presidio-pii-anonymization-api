from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, validator
from typing import List, Dict, Optional
import logging
import json

from presidio_analyzer import AnalyzerEngine, RecognizerResult
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig, OperatorResult
from presidio_anonymizer import DeanonymizeEngine

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Presidio Anonymization API", version="1.0")

analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()
deanonymizer = DeanonymizeEngine()

# Server-side storage for anonymization mappings
anonymization_store: Dict[str, Dict] = {}


class AnonymizeRequest(BaseModel):
    text: str
    language: str = "en"
    # optional operator config per entity type
    operators: Optional[Dict[str, dict]] = None
    
    @validator('text')
    def text_not_empty(cls, v):
        if not v or not v.strip():
            raise ValueError('Text cannot be empty')
        if len(v) > 10000:
            raise ValueError('Text exceeds maximum length of 10000 characters')
        return v


class AnonymizeResponse(BaseModel):
    anonymized_text: str
    anonymizer_results: List[dict]


class DeanonymizeRequest(BaseModel):
    text: str
    anonymizer_results: List[dict]  # Required: must include anonymized_value and original_value
    # optional reverse-operator config (no longer used with direct replacement)
    operators: Optional[Dict[str, dict]] = None
    
    @validator('text')
    def text_not_empty(cls, v):
        if not v or not v.strip():
            raise ValueError('Text cannot be empty')
        return v


class DeanonymizeResponse(BaseModel):
    deanonymized_text: str


@app.post("/anonymize", response_model=AnonymizeResponse)
def anonymize_data(request: AnonymizeRequest):
    try:
        logger.info(f"Processing anonymization request with language: {request.language}")

        # 1) Detect PII
        try:
            analyzer_results = analyzer.analyze(
                text=request.text,
                language=request.language,
                return_decision_process=False,
            )
        except Exception as e:
            logger.error(f"Analyzer error: {str(e)}")
            raise HTTPException(status_code=400, detail=f"Analysis failed: {str(e)}")

        # 2) Prepare and validate operator configs
        final_operators = {}
        if request.operators:
            try:
                for entity, cfg in request.operators.items():
                    if "type" not in cfg:
                        raise ValueError(f"Missing 'type' in operator config for entity: {entity}")
                    final_operators[entity] = cfg
            except Exception as e:
                logger.error(f"Operator config validation error: {str(e)}")
                raise HTTPException(status_code=400, detail=f"Invalid operator config: {str(e)}")

        # convert final_operators to OperatorConfig objects for the anonymizer
        ops = {}
        for entity_type, op_config in final_operators.items():
            ops[entity_type] = OperatorConfig(op_config["type"], op_config.get("params", {}))

        # 3) Anonymize
        try:
            result = anonymizer.anonymize(
                text=request.text,
                analyzer_results=analyzer_results,
                operators=ops,
            )
        except Exception as e:
            logger.error(f"Anonymization error: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Anonymization failed: {str(e)}")

        # 4) Build stateless mapping payload (zip anonymized items with original detections)
        detections = []
        for res in analyzer_results:
            detections.append({
                "entity_type": res.entity_type,
                "start": res.start,
                "end": res.end,
                "original_value": request.text[res.start:res.end],
                "score": res.score,
            })

        # helper to read fields whether item is a dict or an object
        def _get(itm, key):
            try:
                if isinstance(itm, dict):
                    return itm.get(key)
            except Exception:
                pass
            return getattr(itm, key, None)

        # BEST FIX: Match by actual position when possible
        # First, try to match detections and items by their original/anonymized positions
        # For items at lower positions, match to closest detection of same type
        # This works because lower positions are less affected by length changes from earlier replacements
        
        combined_items = []
        used_det_indices = set()
        
        # Sort items by position for stable matching
        items_sorted = sorted(enumerate(result.items), key=lambda x: _get(x[1], "start"))
        
        for orig_itm_idx, itm in items_sorted:
            itm_entity = _get(itm, "entity_type")
            itm_pos = _get(itm, "start")
            
            # Find all detections of the same entity type that haven't been used
            available_dets = [
                (i, d) for i, d in enumerate(detections)
                if d["entity_type"] == itm_entity and i not in used_det_indices
            ]
            
            if not available_dets:
                logger.warning(f"No available detections for {itm_entity}")
                combined_items.append({
                    "start": itm_pos,
                    "end": _get(itm, "end"),
                    "entity_type": itm_entity,
                    "anonymized_value": _get(itm, "text") or _get(itm, "anonymized_value"),
                    "original_value": "",
                    "operator": _get(itm, "operator"),
                })
                continue
            
            # Match to the closest detection
            best_det_idx, best_det = min(
                available_dets,
                key=lambda x: abs(x[1]["start"] - itm_pos)
            )
            
            used_det_indices.add(best_det_idx)
            combined_items.append({
                "start": itm_pos,
                "end": _get(itm, "end"),
                "entity_type": itm_entity,
                "anonymized_value": _get(itm, "text") or _get(itm, "anonymized_value"),
                "original_value": best_det["original_value"],
                "operator": _get(itm, "operator"),
            })

        # Return full anonymizer_results with both anonymized and original values
        # Client will send this back for deanonymization
        anonymizer_metadata = [
            {
                "entity_type": item.get("entity_type"),
                "start": item.get("start"),
                "end": item.get("end"),
                "anonymized_value": item.get("anonymized_value"),
                "original_value": item.get("original_value"),  # Include for deanonymization
            }
            for item in combined_items
        ]

        logger.info(f"Anonymization successful. Detected {len(analyzer_results)} PII entities")

        return {
            "anonymized_text": result.text,
            "anonymizer_results": anonymizer_metadata,
        }
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in anonymize endpoint: {str(e)}")
        raise HTTPException(status_code=500, detail="An unexpected error occurred")


@app.post("/deanonymize", response_model=DeanonymizeResponse)
def deanonymize_data(request: DeanonymizeRequest):
    try:
        logger.info(f"Processing deanonymization request")

        # Use anonymizer_results to reconstruct original text
        if not request.anonymizer_results:
            raise HTTPException(status_code=400, detail="anonymizer_results is required for deanonymization")

        # Reconstruct original by replacing anonymized substrings with original values
        # Process items in reverse order (highest position first) so replacements don't shift subsequent positions
        text = request.text
        for item in sorted(request.anonymizer_results, key=lambda x: x.get("start", 0), reverse=True):
            start = item.get("start")
            end = item.get("end")
            original_value = item.get("original_value", "")
            anonymized_value = item.get("anonymized_value", "")
            
            if start is None or end is None:
                logger.warning(f"Skipping item with missing start/end: {item}")
                continue
            
            # Bounds check
            if start < 0 or end > len(text) or start > end:
                logger.warning(f"Skipping item with invalid bounds [{start}:{end}] (text length: {len(text)})")
                continue
            
            # Verify the actual text matches expected anonymized value (safety check)
            actual_text = text[start:end]
            if actual_text != anonymized_value:
                logger.warning(
                    f"Position mismatch at [{start}:{end}]: expected '{anonymized_value}' "
                    f"but found '{actual_text}'. Skipping this item."
                )
                continue
            
            # Replace anonymized value with original value
            text = text[:start] + original_value + text[end:]
        
        logger.info(f"Deanonymization successful")
        return {"deanonymized_text": text}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Deanonymization failed: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Deanonymization failed: {str(e)}")
