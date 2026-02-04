from presidio_analyzer import AnalyzerEngine

# Create analyzer engine
analyzer = AnalyzerEngine()

# Get all supported entities for English
supported_entities = analyzer.get_supported_entities()

print("=" * 60)
print("PRESIDIO SUPPORTED PII ENTITIES")
print("=" * 60)

for entity in sorted(supported_entities):
    print(f"  • {entity}")

print("\n" + "=" * 60)
print(f"Total Entities Supported: {len(supported_entities)}")
print("=" * 60)

# Get detailed information about each recognizer
print("\nDETAILED RECOGNIZERS:")
print("=" * 60)

for recognizer in analyzer.registry.recognizers:
    print(f"\n{recognizer.entity_type}:")
    print(f"  Name: {recognizer.__class__.__name__}")
    print(f"  Supported Languages: {recognizer.supported_languages}")
