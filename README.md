# 🔐 Presidio PII Anonymization API

A secure, production-ready REST API for detecting and anonymizing Personally Identifiable Information (PII) using Microsoft Presidio and FastAPI.

This service replaces sensitive data with unique placeholders and allows safe deanonymization using server-side stored mappings.

---

## 🚀 Features

- 🔍 Detects PII using Microsoft Presidio
- 🧠 Deterministic anonymization using unique placeholders (`__PII_0__`, `__PII_1__`, etc.)
- 🔐 Secure server-side mapping storage
- 🔄 Deanonymization via mapping ID (no PII exposed to client)
- ⚡ Built with FastAPI (async support)
- 🧹 Automatic mapping expiration (TTL cleanup)
- 🧩 Pydantic v2 validation

---

## 🏗️ Architecture Overview

1. Client sends text
2. API detects PII entities
3. Each PII is replaced with a unique placeholder
4. Original values stored securely on the server
5. Client receives anonymized text + mapping ID
6. Deanonymization restores original text using mapping ID

---

## 📦 Installation

```bash
git clone https://github.com/YOUR_USERNAME/presidio-pii-anonymization-api.git
cd presidio-pii-anonymization-api

python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

pip install -r requirements.txt
```

---

## ▶ Running the Server

### Development

```bash
uvicorn app:app --reload
```

### Production

```bash
uvicorn app:app --host 0.0.0.0 --port 8000 --workers 4
```

---

## 📌 API Endpoints

### 🔹 POST `/anonymize`

**Request**

```json
{
  "text": "My name is John Doe and my SSN is 123-45-6789"
}
```

**Response**

```json
{
  "anonymized_text": "My name is __PII_0__ and my SSN is __PII_1__",
  "mapping_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479"
}
```

---

### 🔹 POST `/deanonymize`

**Request**

```json
{
  "text": "My name is __PII_0__ and my SSN is __PII_1__",
  "mapping_id": "f47ac10b-58cc-4372-a567-0e02b2c3d479"
}
```

**Response**

```json
{
  "deanonymized_text": "My name is John Doe and my SSN is 123-45-6789"
}
```

---

## ⏳ Mapping Expiration

Mappings are stored in memory and automatically expire after **30 minutes**.

---

## 🛡️ Security Design

- PII never returned to client after anonymization
- Deanonymization requires server-side mapping ID
- No trust placed in client-provided original values
- Unique placeholders prevent span-matching errors

---

## 🧰 Tech Stack

- FastAPI
- Microsoft Presidio
- Pydantic v2
- Uvicorn

---

## 📈 Future Improvements

- Redis-based mapping store
- Authentication & API keys
- Rate limiting
- Audit logging
- Docker & Kubernetes deployment

---
