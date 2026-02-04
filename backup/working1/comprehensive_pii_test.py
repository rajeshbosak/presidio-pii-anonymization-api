comprehensive_pii_text2 = """
CONFIDENTIAL DOCUMENT - PERSONAL INFORMATION RECORD

Patient Profile:
Name: Dr. James Mitchell
Email: james.mitchell@healthcenter.com
Phone: +1-555-234-5678
Mobile: (212) 555-0198
Location: New York, USA
Date of Birth: March 15, 1985
Appointment: 2026-02-15 at 10:30 AM

Financial Information:
Credit Card: 4532-1488-0343-6467
Bank Account: 9876543210
Social Security Number: 987-65-4321
ITIN: 912-70-1234
Bank IBAN: DE89370400440532013000

Professional Licenses:
Medical License Number: LIC-2845629-MD
UK NHS Number: 4513 594 912
NRP Tax ID: NRP-891-567-2024

Digital Identifiers:
Passport Number: P87654321
Driver's License: DL-NY-78945612
Home IP Address: 192.168.1.100
Office IP: 2001:0db8:85a3:0000:0000:8a2e:0370:7334
Company Website: https://www.healthcenter.com/secure/patient-portal
Portfolio: https://example.com/james-mitchell

Cryptocurrency:
Bitcoin Wallet: 1A1z7agoat2YLZW53ooLybFtg6idoaHSc
Ethereum Address: 0x742d35Cc6634C0532925a3b844Bc7e7595f42bE

Banking & International:
SWIFT Code for Germany Bank IBAN: DEUTDE89370400440532013000
Previous International Transaction (France): FR1420041010050500013M02606

Additional Contact:
Work Email: j.mitchell@healthcenter.edu
Secondary Phone: 555-987-6543
Reference Date: 01/15/2026

This document was created on 2026-02-05 and contains sensitive personal information.
"""


comprehensive_pii_text = """Dr. James Mitchell, a 38-year-old physician residing in New York, USA, has been a valued member of our healthcare network since March 15, 1985. He can be reached via email at james.mitchell@healthcenter.com or by phone at +1-555-234-5678, with an alternative mobile number of (212) 555-0198. His upcoming appointment is scheduled for 2026-02-15 at 10:30 AM. For administrative purposes, his Social Security Number is 987-65-4321, his US Individual Taxpayer Identification Number (ITIN) is 912-70-1234, and his US Passport Number is P87654321. His medical license, registered under license number LIC-2845629-MD, certifies him as an MD. Additionally, his UK NHS number is 4513 594 912, and for tax identification in non-resident capacity, his NRP Tax ID is NRP-891-567-2024. His financial accounts include a credit card ending in 4532-1488-0343-6467 and a bank account numbered 9876543210 with IBAN code DE89370400440532013000, also associated with a secondary IBAN for international transactions: FR1420041010050500013M02606. His US driver's license identifier is DL-NY-78945612. For digital communications, his home network operates from IP address 192.168.1.100, while his office infrastructure uses IPv6 address 2001:0db8:85a3:0000:0000:8a2e:0370:7334. He maintains a professional portfolio at https://example.com/james-mitchell and manages patient data through https://www.healthcenter.com/secure/patient-portal. His cryptocurrency holdings include Bitcoin wallet 1A1z7agoat2YLZW53ooLybFtg6idoaHSc and Ethereum address 0x742d35Cc6634C0532925a3b844Bc7e7595f42bE. Secondary contact information includes his work email j.mitchell@healthcenter.edu and secondary phone 555-987-6543. Documentation for this record was prepared on 01/15/2026 and is valid as of 2026-02-05."""

# Test script to detect all PII entities
# if __name__ == "__main__":
#     from presidio_analyzer import AnalyzerEngine
    
#     analyzer = AnalyzerEngine()
#     results = analyzer.analyze(
#         text=comprehensive_pii_text,
#         language="en",
#         return_decision_process=False
#     )


#     print(results)

#     print("\n" )
    
#     print("=" * 70)
#     print("PII ENTITIES DETECTED")
#     print("=" * 70)
    
#     # Group results by entity type
#     entities_dict = {}
#     for result in results:
#         entity_type = result.entity_type
#         if entity_type not in entities_dict:
#             entities_dict[entity_type] = []
#         entities_dict[entity_type].append(result)
    
#     # Display results
#     for entity_type in sorted(entities_dict.keys()):
#         print(f"\n{entity_type}:")
#         for result in entities_dict[entity_type]:
#             detected_text = comprehensive_pii_text[result.start:result.end]
#             print(f"  • {detected_text:<30} (Score: {result.score:.2f})")
    
#     print("\n" + "=" * 70)
#     print(f"Total PII Entities Found: {len(results)}")
#     print(f"Unique Entity Types: {len(entities_dict)}")
#     print("=" * 70)

