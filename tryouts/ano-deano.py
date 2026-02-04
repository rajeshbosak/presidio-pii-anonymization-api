from presidio_anonymizer import AnonymizerEngine,DeanonymizeEngine
from presidio_anonymizer.entities import RecognizerResult, OperatorConfig, OperatorResult
import re


# Initialize the engine:
engine = AnonymizerEngine()

de_engine = DeanonymizeEngine()

# Invoke the anonymize function with the text, 
# analyzer results (potentially coming from presidio-analyzer) and
# Operators to get the anonymization output:
result = engine.anonymize(
    text="My name is Bond, James Bond",
    analyzer_results=[
        RecognizerResult(entity_type="PERSON", start=11, end=15, score=0.8),
        RecognizerResult(entity_type="PERSON", start=17, end=27, score=0.8),
    ],
    operators={"PERSON": OperatorConfig("replace", {"new_value": "BIP"})},
)

print(result)

print("Initialize the deanonymization engine")

text_to_deanonymize = result.text

# Find the spans of the placeholder added by anonymization (here "BIP")
entities = [
    OperatorResult(start=m.start(), end=m.end(), entity_type="PERSON")
    for m in re.finditer(re.escape("BIP"), text_to_deanonymize)
]

print("Spans found for deanonymization:", [(e.start, e.end) for e in entities])

# Note: using "replace" here just substitutes a fixed value. Replace is not reversible.
final_result = de_engine.deanonymize(
    text=text_to_deanonymize,
    entities=entities,
    operators={"DEFAULT": OperatorConfig("replace", {"new_value": "James Bond"})},
)

print(final_result)