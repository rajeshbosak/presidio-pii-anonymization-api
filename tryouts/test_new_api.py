#!/usr/bin/env python3
import requests, time
from comprehensive_pii_test import comprehensive_pii_text

time.sleep(2)  # Wait for server to start

text = comprehensive_pii_text
print(f"Testing with {len(text)} char text")

resp = requests.post('http://localhost:8000/anonymize', json={'text': text, 'language': 'en'})
print(f"Anonymize Status: {resp.status_code}")

if resp.status_code != 200:
    print(f"Error: {resp.text[:200]}")
    exit(1)

anon_resp = resp.json()
anon_text = anon_resp['anonymized_text']
results = anon_resp['anonymizer_results']

print(f"✓ Anonymized: {len(anon_text)} chars, {len(results)} items")
print(f"Sample result: {results[0] if results else 'No results'}")

deAnon_resp = requests.post('http://localhost:8000/deanonymize',
                            json={'text': anon_text, 'anonymizer_results': results})
print(f"Deanonym Status: {deAnon_resp.status_code}")

if deAnon_resp.status_code != 200:
    print(f"Error: {deAnon_resp.text}")
    exit(1)

deanon_text = deAnon_resp.json()['deanonymized_text']

if deanon_text == text:
    print("✅ SUCCESS: Perfect round-trip!")
else:
    diffs = sum(1 for c1, c2 in zip(text, deanon_text) if c1 != c2)
    print(f"❌ FAILED: {diffs} character differences")
    for i, (c1, c2) in enumerate(zip(text, deanon_text)):
        if c1 != c2:
            print(f"First diff at position {i}")
            print(f"  Original:     {text[max(0,i-20):i+20]!r}")
            print(f"  Deanonymized: {deanon_text[max(0,i-20):i+20]!r}")
            break
