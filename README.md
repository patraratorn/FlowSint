# FlowSint 🚀
### Visual Network Reconnaissance & OSINT Framework

**FlowSint** is a high-performance, visual intelligence tool designed for security researchers and network administrators. It combines real-time **OSINT (Open Source Intelligence)** with **active network scanning** to provide a unified, interactive graph-based view of an infrastructure's attack surface.

---

## ✨ Key Features

-   **Interactive Network Graph**: Powered by React Flow / Cytoscape, allowing you to visualize connections between Domains, IPs, and Threat Actors.
-   **Subdomain Discovery**: Leverages Certificate Transparency (CT) logs via `crt.sh` to bypass wildcard certificates and find hidden infrastructure.
-   **Port Scanning & Service Detection**: High-speed asynchronous port scanning with accurate service identification.
-   **OS Fingerprinting**: Deep analysis of service banners (like SSH) to identify underlying Operating Systems and versions.
-   **Tech Stack Introspection**: Identifies CMS (WordPress, Drupal), Frameworks (React, Vue, Laravel), and server-side languages.
-   **SSL Certificate Inspection**: Extracts issuer info, expiration dates, and Subject Alternative Names (SANs) for expanded recon.
-   **Mass Health/Liveness Check**: Quickly identify active hosts within a discovered network range.

---

## 🛠️ Technology Stack

-   **Frontend**: Next.js, React, Tailwind CSS, Lucide Icons, Cytoscape.js.
-   **Backend**: Python, FastAPI, Asyncio, Neo4j (Graph Database).
-   **Scanning**: Custom asynchronous scanning engine using Python's `socket` and `ssl` libraries.

---

## 🚀 Installation & Setup

### 1. Prerequisites
- Docker & Docker Compose (for Neo4j)
- Python 3.10+
- Node.js 18+

### 2. Backend Setup
```bash
cd backend
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

### 3. Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

### 4. Database
Ensure Neo4j is running via Docker:
```bash
docker-compose up -d
```

---

## 🛡️ Educational Purpose
*This tool is intended for educational and authorized security testing purposes only. Use it responsibly and always ensure you have permission before scanning any target.*

---

**Developed with 💻 by Antigravity**
