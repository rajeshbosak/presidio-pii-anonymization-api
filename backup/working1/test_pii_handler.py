"""
Test script for anonymizer and deanonymizer
"""

from pii_handler import get_pii_handler
from comprehensive_pii_test import comprehensive_pii_text


def main():
    # Get handler instance
    handler = get_pii_handler()
    
    print("\n" + "="*80)
    print("ORIGINAL TEXT")
    print("="*80)
    print(comprehensive_pii_text[:300] + "...\n")
    
    # Anonymize
    print("="*80)
    print("ANONYMIZING...")
    print("="*80)
    
    anonymized_text, mapping_id, metadata = handler.anonymize(
        text=comprehensive_pii_text,
        language="en"
    )
    
    print(f"\n✓ Anonymization successful!")
    print(f"  Mapping ID: {mapping_id}\n")
    
    print("ANONYMIZED TEXT:")
    print("-"*80)
    # print(anonymized_text[:400] + "...\n")
    print(anonymized_text + "...\n")
    
    # Show mapping statistics
    print("="*80)
    print("MAPPING STATISTICS")
    print("="*80)
    
    stats = handler.get_mapping_stats(mapping_id)
    print(f"Total Entities Detected: {stats['total_entities_detected']}")
    print(f"Unique Entity Types: {stats['unique_entity_types']}\n")
    
    print("Breakdown by Entity Type:")
    for entity_type, count in sorted(stats['entity_types_found'].items()):
        print(f"  • {entity_type:<25}: {count}")
    
    # Show sample detections
    print("\n" + "="*80)
    print("SAMPLE DETECTIONS (First 5)")
    print("="*80)
    
    for i, meta in enumerate(metadata[:5], 1):
        print(f"\n{i}. {meta['entity_type']}")
        print(f"   Original: {meta['original_value']}")
        print(f"   Position: [{meta['start']}:{meta['end']}]")
    
    # Deanonymize
    print("\n" + "="*80)
    print("DEANONYMIZING...")
    print("="*80)
    
    deanonymized_text = handler.deanonymize(
        anonymized_text=anonymized_text,
        mapping_id=mapping_id
    )
    
    print(f"\n✓ Deanonymization successful!")
    print("\nDEANONYMIZED TEXT:")
    print("-"*80)
    # print(deanonymized_text[:400] + "...\n")
    print(deanonymized_text + "...\n")
    
    # Verify
    print("="*80)
    print("VERIFICATION")
    print("="*80)
    
    if deanonymized_text == comprehensive_pii_text:
        print("✓ SUCCESS: Deanonymized text matches original text perfectly!")
    else:
        print("✗ MISMATCH: Deanonymized text differs from original")
        print(f"  Original length: {len(comprehensive_pii_text)}")
        print(f"  Deanonymized length: {len(deanonymized_text)}")
    
    # Cleanup
    print("\n" + "="*80)
    print("CLEANUP")
    print("="*80)
    
    if handler.clear_mapping(mapping_id):
        print(f"✓ Mapping {mapping_id} cleared from memory")
    else:
        print(f"✗ Failed to clear mapping")
    
    print("\n" + "="*80)


if __name__ == "__main__":
    main()
