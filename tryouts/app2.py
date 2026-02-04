from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, validator
from typing import List, Dict, Optional
import logging
import uuid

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
    mapping_id: str


class DeanonymizeRequest(BaseModel):
    text: str
    anonymizer_results: List[dict]
    # optional reverse-operator config
    operators: Optional[Dict[str, dict]] = None
    mapping_id: Optional[str] = None
    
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
        ops = {}
        if request.operators:
            try:
                for entity, cfg in request.operators.items():
                    if "type" not in cfg:
                        raise ValueError(f"Missing 'type' in operator config for entity: {entity}")
                    ops[entity] = OperatorConfig(cfg["type"], cfg.get("params", {}))
            except Exception as e:
                logger.error(f"Operator config validation error: {str(e)}")
                raise HTTPException(status_code=400, detail=f"Invalid operator config: {str(e)}")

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

        # 4) Store mapping server-side and prepare response
        mapping_id = str(uuid.uuid4())
        anonymization_store[mapping_id] = {
            "original_text": request.text,
            "anonymized_text": result.text,
            "analyzer_results": analyzer_results,
            "items": result.items,
            "operators": ops,
        }
        
        anonymizer_metadata = [
            {
                "entity_type": item["entity_type"],
                "start": item["start"],
                "end": item["end"],
            }
            for item in result.items
        ]

        logger.info(f"Anonymization successful. Mapping ID: {mapping_id}. Detected {len(analyzer_results)} PII entities")
        
        return {
            "anonymized_text": result.text,
            "anonymizer_results": anonymizer_metadata,
            "mapping_id": mapping_id,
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
        
        # Check if mapping_id is provided for server-side mapping
        if request.mapping_id:
            if request.mapping_id not in anonymization_store:
                logger.warning(f"Mapping ID not found: {request.mapping_id}")
                raise HTTPException(status_code=404, detail=f"Mapping ID '{request.mapping_id}' not found")
            
            stored_data = anonymization_store[request.mapping_id]
            ops = stored_data["operators"]
            op_results = [
                OperatorResult(
                    start=item["start"],
                    end=item["end"],
                    entity_type=item["entity_type"],
                )
                for item in stored_data["items"]
            ]
            logger.info(f"Using stored mapping data for mapping ID: {request.mapping_id}")
        else:
            # Prepare operator configs from request
            ops = {}
            if request.operators:
                try:
                    for entity, cfg in request.operators.items():
                        if "type" not in cfg:
                            raise ValueError(f"Missing 'type' in operator config for entity: {entity}")
                        ops[entity] = OperatorConfig(cfg["type"], cfg.get("params", {}))
                except Exception as e:
                    logger.error(f"Operator config validation error: {str(e)}")
                    raise HTTPException(status_code=400, detail=f"Invalid operator config: {str(e)}")

            # Build OperatorResult list from request
            try:
                op_results = [
                    OperatorResult(
                        start=entity["start"],
                        end=entity["end"],
                        entity_type=entity["entity_type"],
                    )
                    for entity in request.anonymizer_results
                ]
            except KeyError as e:
                logger.error(f"Invalid anonymizer results format: {str(e)}")
                raise HTTPException(status_code=400, detail=f"Invalid anonymizer results format: missing {str(e)}")

        # Deanonymize
        try:
            out = deanonymizer.deanonymize(
                text=request.text,
                entities=op_results,
                operators=ops
            )
        except Exception as e:
            logger.error(f"Deanonymization error: {str(e)}")
            raise HTTPException(status_code=500, detail=f"Deanonymization failed: {str(e)}")

        logger.info(f"Deanonymization successful")
        return {"deanonymized_text": out.text}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Unexpected error in deanonymize endpoint: {str(e)}")
        raise HTTPException(status_code=500, detail="An unexpected error occurred")
