from fastapi import FastAPI, HTTPException, Body
from fastapi.middleware.cors import CORSMiddleware
from database import db
from models import GraphData, GraphNode, GraphEdge, CreateNodeRequest, InvestigateRequest, ScanRequest, DeleteNodeRequest, DeleteNodesRequest
import random
import dns.resolver
import requests
import whois
import json
import asyncio
import socket
import re
import ssl
import tldextract
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor
import urllib3

# Suppress insecure request warnings for SSL
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = FastAPI(title="Flowsint API")

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 8000: "HTTP-ALT", 8080: "HTTP-PROXY"
}

def format_date(dt):
    if dt is None: return "Unknown"
    if isinstance(dt, list): dt = dt[0]
    if isinstance(dt, datetime): return dt.strftime("%Y-%m-%d %H:%M:%S")
    return str(dt)

def clean_banner(banner_bytes):
    if not banner_bytes: return "No banner"
    try:
        text = banner_bytes.decode('utf-8', errors='ignore').strip()
        if "HTTP/" in text:
            server_match = re.search(r"Server:\s*(.*)", text, re.IGNORECASE)
            if server_match: return f"Server: {server_match.group(1).strip()}"
        text = text.split('\n')[0].strip()
        text = re.sub(r'[^\x20-\x7E]', '', text)
        return text if text else "No printable banner"
    except: return "Binary data"

def detect_os_from_banner(banner: str):
    """
    Fingerprint OS based on SSH/Service banners (RELAXED MATCHING).
    """
    if not banner or banner == "No response": return None
    
    # DEBUG LOG for the developer
    print(f"DEBUG BANNER: {banner}")
    
    b = banner.lower()
    
    # Detailed Ubuntu Mappings (Handles 'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1')
    if "ubuntu" in b:
        if "9.6p1" in b: return {"os_name": "Ubuntu", "version": "24.04", "full_name": "Ubuntu 24.04 LTS (Noble Numbat)", "icon": "ubuntu"}
        if "8.9p1" in b: return {"os_name": "Ubuntu", "version": "22.04", "full_name": "Ubuntu 22.04 LTS (Jammy Jellyfish)", "icon": "ubuntu"}
        if "8.2p1" in b: return {"os_name": "Ubuntu", "version": "20.04", "full_name": "Ubuntu 20.04 LTS (Focal Fossa)", "icon": "ubuntu"}
        if "7.6p1" in b: return {"os_name": "Ubuntu", "version": "18.04", "full_name": "Ubuntu 18.04 LTS (Bionic Beaver)", "icon": "ubuntu"}
        if "7.2p2" in b: return {"os_name": "Ubuntu", "version": "16.04", "full_name": "Ubuntu 16.04 LTS (Xenial Xerus)", "icon": "ubuntu"}
        return {"os_name": "Ubuntu", "version": "Generic", "full_name": "Ubuntu Linux", "icon": "ubuntu"}
        
    # Debian OS Mappings
    if "debian" in b:
        if "9.2p1" in b: return {"os_name": "Debian", "version": "12", "full_name": "Debian 12 (Bookworm)", "icon": "debian"}
        if "8.4p1" in b: return {"os_name": "Debian", "version": "11", "full_name": "Debian 11 (Bullseye)", "icon": "debian"}
        if "7.9p1" in b: return {"os_name": "Debian", "version": "10", "full_name": "Debian 10 (Buster)", "icon": "debian"}
        return {"os_name": "Debian", "version": "Generic", "full_name": "Debian GNU/Linux", "icon": "debian"}

    if "freebsd" in b: return {"os_name": "FreeBSD", "version": "Unknown", "full_name": "FreeBSD System", "icon": "freebsd"}
    if "cisco" in b or "nx-os" in b: return {"os_name": "Cisco", "version": "NX-OS", "full_name": "Cisco NX-OS Device", "icon": "unknown"}

    # Fallback for OpenSSH even without OS string
    if "ssh-2.0-openssh_8.9p1" in b: return {"os_name": "Ubuntu", "version": "22.04", "full_name": "Ubuntu 22.04 LTS (Likely)", "icon": "ubuntu"}

    return None

def detect_web_tech(ip: str, port: int):
    """
    Fingerprint Web Technologies (CMS, Frameworks, Languages).
    """
    tech_stack = []
    try:
        protocol = "https" if port == 443 else "http"
        url = f"{protocol}://{ip}:{port}/"
        
        # Performance focused request
        response = requests.get(url, timeout=3, verify=False, allow_redirects=True)
        
        # 1. Header Analysis
        headers = response.headers
        if "Server" in headers: tech_stack.append(headers["Server"])
        if "X-Powered-By" in headers: tech_stack.append(headers["X-Powered-By"])
        if "X-Generator" in headers: tech_stack.append(headers["X-Generator"])
        
        # 2. Body / Content Analysis
        body = response.text.lower()
        if "wp-content" in body or "wp-includes" in body: tech_stack.append("WordPress")
        if "drupal" in body: tech_stack.append("Drupal")
        if "joomla" in body: tech_stack.append("Joomla")
        if "laravel" in body: tech_stack.append("Laravel")
        if "react" in body or "_next" in body: tech_stack.append("React/Next.js")
        if "vue" in body: tech_stack.append("Vue.js")
        if "bootstrap" in body: tech_stack.append("Bootstrap")
        if "tailwind" in body: tech_stack.append("Tailwind CSS")
        if "jquery" in body: tech_stack.append("jQuery")
        
    except Exception as e:
        print(f"DEBUG TECH SCAN ERROR: {e}")
        
    # Return unique tags, cleaned
    return sorted(list(set(tech_stack)))

def get_ssl_info(ip: str, port: int):
    """
    Extract SSL/TLS Certificate details.
    """
    try:
        # Create context that loads system CA certs but allows unverified/mismatched
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_REQUIRED # Required to populate getpeercert() dict
        
        cert = None
        try:
            # Try with verification first (using IP as hostname-ish or None)
            with socket.create_connection((ip, port), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=None) as ssock:
                    cert = ssock.getpeercert()
        except:
            # Fallback for self-signed or invalid certs (will likely return empty dict)
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((ip, port), timeout=3) as sock:
                with context.wrap_socket(sock) as ssock:
                    cert = ssock.getpeercert()

        if not cert: return None

        # Extract Common Name (CN) from subject
        subject_list = cert.get('subject', [])
        subject_dict = {}
        for rdn in subject_list:
            for item in rdn:
                subject_dict[item[0]] = item[1]
        common_name = subject_dict.get('commonName', 'Unknown')
        
        # Extract Issuer Organization
        issuer_list = cert.get('issuer', [])
        issuer_dict = {}
        for rdn in issuer_list:
            for item in rdn:
                issuer_dict[item[0]] = item[1]
        issuer = issuer_dict.get('organizationName', issuer_dict.get('commonName', 'Unknown'))
        
        # Date processing
        not_after_str = cert.get('notAfter')
        days_remaining = 0
        status = "Expired"
        if not_after_str:
            # Format: 'Feb 13 12:00:00 2025 GMT'
            expiry_date = datetime.strptime(not_after_str, '%b %d %H:%M:%S %Y %Z')
            delta = expiry_date - datetime.utcnow()
            days_remaining = delta.days
            status = "Valid" if days_remaining > 0 else "Expired"
            
        # Subject Alternative Names (SANs) - Crucial for OSINT
        sans = [x[1] for x in cert.get('subjectAltName', []) if x[0] == 'DNS']
        
        return {
            "subject": common_name,
            "issuer": issuer,
            "expiry": not_after_str,
            "days_remaining": days_remaining,
            "status": status,
            "sans": sans
        }
    except Exception as e:
        print(f"DEBUG SSL SCAN ERROR: {e}")
        return None

async def scan_port(ip, port):
    try:
        ssl_ctx = None
        if port == 443:
            ssl_ctx = ssl.create_default_context()
            ssl_ctx.check_hostname = False
            ssl_ctx.verify_mode = ssl.CERT_NONE
        
        # Use asyncio.open_connection for high-performance async scanning
        conn_coro = asyncio.open_connection(ip, port, ssl=ssl_ctx)
        reader, writer = await asyncio.wait_for(conn_coro, timeout=1.0)
        
        banner = "No response"
        try:
            if port in [80, 443, 8000, 8080]:
                probe = f"GET / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
                writer.write(probe.encode())
                await writer.drain()
            
            data = await asyncio.wait_for(reader.read(1024), timeout=1.5)
            banner = clean_banner(data)
        except: 
            pass
        finally:
            writer.close()
            try: await writer.wait_closed()
            except: pass
        
        os_info = detect_os_from_banner(banner)
        
        # Web Tech Fingerprinting
        tech_stack = []
        if port in [80, 443, 8000, 8080, 8443]:
            # Run in thread pool to avoid blocking async loop too much, 
            # though requests is sync. For 1-2 ports it's fine.
            tech_stack = detect_web_tech(ip, port)

        # SSL Certificate Inspection
        ssl_info = None
        if port in [443, 8443]:
            ssl_info = get_ssl_info(ip, port)

        return {
            "port": port, 
            "service": PORT_SERVICES.get(port, "Unknown"), 
            "status": "open", 
            "banner": banner,
            "os_info": os_info,
            "tech_stack": tech_stack,
            "ssl_info": ssl_info
        }
    except: 
        return None

def get_subdomains_crtsh(domain_input: str):
    ext = tldextract.extract(domain_input)
    if not ext.suffix:
        root_domain = ext.domain
    else:
        root_domain = f"{ext.domain}.{ext.suffix}"
    
    print(f"DEBUG: Stripped {domain_input} to root: {root_domain}")
    
    try:
        url = f"https://crt.sh/?q=%.{root_domain}&output=json"
        response = requests.get(url, timeout=15)
        
        if response.status_code != 200: 
            print(f"DEBUG: crt.sh status {response.status_code}")
            return []
            
        data = response.json()
        subdomains = set()
        for entry in data:
            name = entry.get("name_value", "").lower()
            for sub in name.split("\n"):
                sub = sub.strip()
                if sub and "*" not in sub and sub != root_domain:
                    subdomains.add(sub)
        
        results = sorted(list(subdomains))[:25]
        print(f"DEBUG: Found {len(results)} Unique Subdomains")
        return results
    except Exception as e:
        print(f"DEBUG: Error querying crt.sh: {e}")
        return []

def resolve_domain_to_ip(domain: str):
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2
        resolver.lifetime = 2
        answers = resolver.resolve(domain, 'A')
        return domain, [str(rdata) for rdata in answers]
    except:
        return domain, None

@app.get("/")
def read_root(): return {"status": "Flowsint Backend Online"}

@app.delete("/api/delete-node")
def delete_node(request: DeleteNodeRequest):
    session = db.get_session()
    try:
        print(f"DEBUG: Deleting node with ID: {request.node_id}")
        session.run("MATCH (n {id: $id}) DETACH DELETE n", id=request.node_id)
        return {"status": "success", "message": f"Node {request.node_id} deleted."}
    except Exception as e:
        print(f"ERROR deleting node: {e}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        session.close()

@app.post("/api/delete-nodes")
def delete_nodes(request: DeleteNodesRequest):
    session = db.get_session()
    try:
        print(f"DEBUG: Batch deleting {len(request.node_ids)} nodes")
        session.run("MATCH (n) WHERE n.id IN $ids DETACH DELETE n", ids=request.node_ids)
        return {"status": "success", "deleted_count": len(request.node_ids)}
    except Exception as e:
        print(f"ERROR batch deleting: {e}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        session.close()

@app.post("/api/scan-ports")
async def scan_ports_endpoint(request: ScanRequest):
    """
    Perform a high-speed asynchronous port scan on a target IP.
    """
    # Use provided ports or fall back to defaults
    ports_to_scan = request.ports if request.ports else list(PORT_SERVICES.keys())
    
    print(f"DEBUG: Scanning IP {request.ip} on {len(ports_to_scan)} ports")
    
    tasks = [scan_port(request.ip, port) for port in ports_to_scan]
    results = await asyncio.gather(*tasks)
    open_ports = [r for r in results if r is not None]
    
    print(f"DEBUG: Found {len(open_ports)} open ports on {request.ip}")
    
    session = db.get_session()
    try:
        ports_json = json.dumps(open_ports)
        session.run("""
            MATCH (i:IP {id: $ip}) 
            SET i.open_ports = $ports, i.last_scanned = $now
        """, ip=request.ip, ports=ports_json, now=datetime.now().isoformat())
    finally: 
        session.close()
    
    return {"ip": request.ip, "open_ports": open_ports}

@app.post("/api/recon/subdomains")
def recon_subdomains(request: InvestigateRequest):
    """
    Detailed subdomain discovery using CT Logs (crt.sh).
    """
    domain = request.domain.strip().lower()
    subdomains = get_subdomains_crtsh(domain)
    # The get_subdomains_crtsh already deduplicates and cleans. 
    # It returns at most 25 for performance, but for recon we might want more.
    # Let's use the helper but maybe refine it if needed.
    return {"subdomains": subdomains, "count": len(subdomains)}

@app.post("/api/discover-subdomains")
def discover_subdomains(request: InvestigateRequest):
    domain = request.domain.strip().lower()
    subdomains = get_subdomains_crtsh(domain)
    if not subdomains:
        return {"status": "success", "count": 0, "data": [], "message": "No new subdomains found."}
    session = db.get_session()
    try:
        for sub in subdomains:
            session.run("MERGE (s:Domain {id: $sub_id}) SET s.label=$sub_id, s.type='domain', s.color='#f59e0b' WITH s MATCH (p:Domain {id: $parent_id}) MERGE (p)-[:SUBDOMAIN]->(s)", sub_id=sub, parent_id=domain)
        return {"status": "success", "count": len(subdomains), "data": subdomains}
    finally: session.close()

@app.post("/api/map-infrastructure")
def map_infrastructure(request: InvestigateRequest):
    domain = request.domain.strip().lower()
    subdomains = get_subdomains_crtsh(domain)
    if not subdomains:
        return {"status": "success", "found_count": 0, "elements": {"nodes": [], "edges": []}}
    results = {}
    with ThreadPoolExecutor(max_workers=25) as executor:
        future_to_sub = {executor.submit(resolve_domain_to_ip, sub): sub for sub in subdomains}
        for future in future_to_sub:
            try:
                sub, ips = future.result()
                if ips: results[sub] = ips
            except: continue
    session = db.get_session()
    new_nodes, new_edges = [], []
    try:
        for sub, ips in results.items():
            session.run("MERGE (s:Domain {id: $sub_id}) SET s.label=$sub_id, s.type='domain', s.color='#f59e0b' WITH s MATCH (p:Domain {id: $parent_id}) MERGE (p)-[:SUBDOMAIN]->(s)", sub_id=sub, parent_id=domain)
            new_nodes.append({"data": {"id": sub, "label": sub, "type": "domain", "color": "#f59e0b"}})
            new_edges.append({"data": {"source": domain, "target": sub, "label": "SUBDOMAIN"}})
            for ip in ips:
                session.run("MERGE (i:IP {id: $ip_id}) SET i.label=$ip_id, i.type='ip', i.color='#06b6d4' WITH i MATCH (s:Domain {id: $sub_id}) MERGE (s)-[:RESOLVES_TO]->(i)", ip_id=ip, sub_id=sub)
                new_nodes.append({"data": {"id": ip, "label": ip, "type": "ip", "color": "#06b6d4"}})
                new_edges.append({"data": {"source": sub, "target": ip, "label": "RESOLVES_TO"}})
        return {"status": "success", "found_count": len(results), "elements": {"nodes": new_nodes, "edges": new_edges}}
    finally: session.close()

@app.post("/api/investigate")
def investigate(request: InvestigateRequest):
    domain = request.domain.strip().lower()
    session = db.get_session()
    try:
        whois_data = {"registrar": "Unknown", "org": "Unknown"}
        try:
            w = whois.whois(domain)
            whois_data.update({"registrar": w.registrar, "org": w.org or w.organization})
        except: pass
        ips = []
        try:
            answers = dns.resolver.resolve(domain, 'A')
            ips = [str(rdata) for rdata in answers]
        except: pass
        session.run("MERGE (d:Domain {id: $id}) SET d.label=$id, d.type='domain', d.color='#f59e0b', d.registrar=$registrar, d.org=$org, d.last_investigated=$now", id=domain, registrar=whois_data["registrar"], org=whois_data["org"], now=datetime.now().isoformat())
        for ip in ips:
            session.run("MERGE (i:IP {id: $ip_id}) SET i.label=$ip_id, i.type='ip', i.color='#06b6d4' WITH i MATCH (d:Domain {id: $domain_id}) MERGE (d)-[:RESOLVES_TO]->(i)", ip_id=ip, domain_id=domain)
        return {"status": "success", "ips": len(ips)}
    finally: session.close()

@app.get("/api/graph-data")
def get_graph_data():
    session = db.get_session()
    nodes, edges = [], []
    try:
        res = session.run("MATCH (n) RETURN n")
        for r in res:
            p = dict(r["n"])
            if 'id' not in p: p['id'] = str(r["n"].element_id)
            nodes.append({"data": p})
        res = session.run("MATCH (a)-[r]->(b) RETURN a, r, b")
        for r in res:
            src, rel, dst = r["a"], r["r"], r["b"]
            edges.append({"data": {"source": src.get("id", str(src.element_id)), "target": dst.get("id", str(dst.element_id)), "label": rel.type}})
        return {"elements": {"nodes": nodes, "edges": edges}}
    finally: session.close()

@app.post("/api/nodes")
def create_node(request: CreateNodeRequest):
    session = db.get_session()
    try:
        color_map = {"threat_actor": "#ef4444", "domain": "#f59e0b", "ip": "#06b6d4"}
        color = color_map.get(request.type, "#cbd5e1")
        l = "Domain" if request.type=="domain" else "IP" if request.type=="ip" else "ThreatActor"
        session.run(f"MERGE (n:{l} {{id: $id}}) SET n.label=$label, n.type=$type, n.color=$color", id=request.label, label=request.label, type=request.type, color=color)
        return {"status": "created"}
    finally: session.close()
