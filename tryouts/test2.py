from pprint import pprint
import json

from presidio_anonymizer import AnonymizerEngine,DeanonymizeEngine
from presidio_anonymizer.entities import OperatorConfig, RecognizerResult


crypto_key = "WmZq4t7w!z%C&F)J"



# # Analyzer output
# analyzer_results = [
#     RecognizerResult(entity_type="PERSON", start=11, end=15, score=0.8),
#     RecognizerResult(entity_type="PERSON", start=17, end=27, score=0.8),
# ]

# text_to_anonymize = "My name is Bond, James Bond"

# anonymizer = AnonymizerEngine()

# # Define anonymization operators
# operators = {
#     "DEFAULT": OperatorConfig("replace", {"new_value": "<ANONYMIZED>"}),
#     "PHONE_NUMBER": OperatorConfig(
#         "mask",
#         {
#             "type": "mask",
#             "masking_char": "*",
#             "chars_to_mask": 12,
#             "from_end": True,
#         },
#     ),
#     "TITLE": OperatorConfig("redact", {}),
# }

# anonymized_results = anonymizer.anonymize(
#     text=text_to_anonymize, analyzer_results=analyzer_results, operators=operators
# )

# print(f"text: {anonymized_results.text}")
# print("detailed result:")

# pprint(json.loads(anonymized_results.to_json()))




engine = AnonymizerEngine()

# Invoke the anonymize function with the text,
# analyzer results (potentially coming from presidio-analyzer)
# and an 'encrypt' operator to get an encrypted anonymization output:
anonymized_result = engine.anonymize(
    text="My name is James Bond",
    analyzer_results=[
        RecognizerResult(entity_type="PERSON", start=11, end=21, score=0.8),
    ],
    operators={"PERSON": OperatorConfig("encrypt", {"key": crypto_key})},
)

print(f"anonymized text: {anonymized_result}")


# Initialize the engine:
de_engine = DeanonymizeEngine()

# Invoke the deanonymize function with the text, anonymizer results
# and a 'decrypt' operator to get the original text as output.
deanonymized_result = de_engine.deanonymize(
    text=anonymized_result.text,
    entities=anonymized_result.items,
    operators={"DEFAULT": OperatorConfig("decrypt", {"key": crypto_key})},
)


print(f"deanonymized text: {deanonymized_result.text}")