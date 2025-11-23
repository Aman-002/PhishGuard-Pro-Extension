#!/usr/bin/env python3
import asyncio 
import re
from datetime import datetime
from typing import List, Dict
from collections import defaultdict
from time import time
import ssl
import socket
import logging
import pickle
import httpx
import whois
from bs4 import BeautifulSoup
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, HttpUrl
from contextlib import asynccontextmanager

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


scan_statistics = {
    "total_scanned": 0,
    "threats_detected": 0,
    "safe_sites": 0,
    "start_time": datetime.now()
}

class URLScanRequest(BaseModel):
    url: HttpUrl

class URLScanResponse(BaseModel):
    url: str
    is_threat: bool
    risk_score: int
    threats: List[str]
    analysis_details: Dict
    scan_time: float

class StatisticsResponse(BaseModel):
    total_scanned: int
    threats_detected: int
    safe_sites: int
    active_since: str

class PhishingDetector:
    def __init__(self):
        self.http_client = httpx.AsyncClient(
            timeout=10.0,
            follow_redirects=True,
            headers={'User-Agent': 'PhishGuard-Scanner/1.0'}
        )
        self.rate_limit = defaultdict(list)
        
        try:
            with open("phishing.pkl", "rb") as f:
                self.model = pickle.load(f)
            logger.info("✓ ML model loaded successfully")
        except Exception as e:
            logger.error(f"Failed to load ML model: {e}")
            self.model = None

    def normalize_url(self, url: str) -> str:
        """Normalize URL for consistent model input."""
        parsed = urlparse(url)
        domain = parsed.netloc.lower()
        if domain.startswith("www."):
            domain = domain[4:]
        path = parsed.path.lower()
        return domain + path
    
    def predict_with_model(self, url: str) -> bool:
        """
        Predict if URL is safe using ML model.
        Returns True if safe, False if phishing.
        """
        if not self.model:
            logger.warning("ML model not available, treating as unsafe")
            return False
            
        try:
            clean_url = self.normalize_url(url)
            prediction = self.model.predict([clean_url])[0]
            is_safe = prediction.lower() == "good"
            logger.info(f"ML prediction for {url}: {prediction} (safe={is_safe})")
            return is_safe
        except Exception as e:
            logger.error(f"Model prediction error for {url}: {e}")
            return False  # Fail closed - treat errors as unsafe

    def check_rate_limit(self, ip: str, limit: int = 20, window: int = 60) -> bool:
        """
        Rate limiting: allow 'limit' requests per 'window' seconds.
        Returns True if request is allowed, False if rate limit exceeded.
        """
        now = time()
        # Remove timestamps outside the window
        self.rate_limit[ip] = [t for t in self.rate_limit[ip] if now - t < window]
        
        if len(self.rate_limit[ip]) >= limit:
            logger.warning(f"Rate limit exceeded for IP: {ip}")
            return False
        
        self.rate_limit[ip].append(now)
        return True

    async def close(self):
        await self.http_client.aclose()

    async def fetch_page(self, url: str) -> str:
        """Fetch page content asynchronously."""
        try:
            response = await self.http_client.get(url)
            if response.status_code == 200:
                soup = BeautifulSoup(response.text, "html.parser")
                # Remove script and style elements
                for script in soup(["script", "style"]):
                    script.extract()
                text = soup.get_text()
                text = re.sub(r"\s+", " ", text).strip()
                return text
        except httpx.TimeoutException:
            logger.warning(f"Timeout fetching page: {url}")
        except Exception as e:
            logger.warning(f"Failed to fetch page {url}: {e}")
        return ""

    async def check_ssl(self, url: str) -> bool:
        """Check if URL has a valid SSL certificate."""
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
            
            if not hostname:
                return False
                
            context = ssl.create_default_context()
            with context.wrap_socket(socket.socket(), server_hostname=hostname) as sock:
                sock.settimeout(5)
                sock.connect((hostname, 443))
                cert = sock.getpeercert()
                return cert is not None
        except Exception as e:
            logger.debug(f"SSL check failed for {url}: {e}")
            return False

    async def get_whois_info(self, domain: str) -> Dict:
        """Run blocking WHOIS in a separate thread."""
        try:
            result = await asyncio.to_thread(whois.whois, domain)
            
            def format_date(d):
                if isinstance(d, list):
                    d = d[0]
                if isinstance(d, datetime):
                    return d.strftime("%Y-%m-%d %H:%M:%S")
                return None
            
            return {
                "domain": result.domain,
                "registrar": result.registrar,
                "creation_date": format_date(result.creation_date),
                "expiration_date": format_date(result.expiration_date)
            }
        except Exception as e:
            logger.debug(f"WHOIS lookup failed for {domain}: {e}")
            return {}

    async def analyze(self, url: str):
        """
        Comprehensive phishing analysis with optimized flow.
        Returns: (is_threat, risk_score, threats, analysis_details)
        """
        threats = []
        analysis_details = {}
        risk_score = 0

        parsed = urlparse(url)
        domain = parsed.netloc

        # --- Phase 1: Quick synchronous checks ---
        if len(domain) > 100:
            threats.append("Unusually long domain")
            risk_score += 20
            
        if re.match(r"^\d+\.\d+\.\d+\.\d+", domain):
            threats.append("IP address used instead of domain")
            risk_score += 30
            
        if any(short in domain for short in ["bit.ly", "tinyurl.com", "t.co", "goo.gl"]):
            threats.append("URL shortener detected")
            risk_score += 25
            
        if re.search(r"[0oO]", domain):
            threats.append("Potential homograph attack")
            risk_score += 15
            
        if domain.count("-") > 10:
            threats.append("Excessive hyphens in domain")
            risk_score += 10
            
        suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
        if any(domain.endswith(tld) for tld in suspicious_tlds):
            threats.append("Suspicious top-level domain")
            risk_score += 20

        analysis_details["domain_analysis"] = {
            "risk_score": risk_score,
            "threats": threats.copy()
        }

        # --- Phase 2: ML model prediction ---
        is_safe = self.predict_with_model(url)
        
        # Early exit for safe URLs with low initial risk
        if is_safe and risk_score < 40:
            logger.info(f"✓ {url} classified as SAFE (quick exit)")
            return False, risk_score, threats, analysis_details
        
        if not is_safe:
            threats.append("ML model flagged as phishing")
            risk_score += 50
            analysis_details["model_analysis"] = {
                "risk_score": 50,
                "flagged": True
            }

        # Early exit for high-risk cases
        if risk_score > 60:
            logger.info(f"🚨 {url} classified as THREAT (risk: {risk_score})")
            return True, risk_score, threats, analysis_details

        # --- Phase 3: Network checks for borderline cases ---
        logger.info(f"Running deep analysis for borderline case: {url}")
        
        ssl_valid, whois_info, page_text = await asyncio.gather(
            self.check_ssl(url),
            self.get_whois_info(domain),
            self.fetch_page(url),
            return_exceptions=True
        )

        # Handle SSL check
        if isinstance(ssl_valid, Exception):
            logger.error(f"SSL check error: {ssl_valid}")
            ssl_valid = False
            
        if not ssl_valid and parsed.scheme == "https":
            threats.append("Invalid or missing SSL certificate")
            risk_score += 20
            analysis_details["ssl_analysis"] = {
                "risk_score": 20,
                "threats": ["ssl_invalid"]
            }

        # Handle WHOIS check
        if isinstance(whois_info, Exception):
            logger.error(f"WHOIS check error: {whois_info}")
            whois_info = {}
            
        if whois_info.get("creation_date"):
            try:
                creation_date = datetime.strptime(
                    whois_info["creation_date"], 
                    "%Y-%m-%d %H:%M:%S"
                )
                days_old = (datetime.now() - creation_date).days
                if days_old < 30:
                    threats.append(f"Recently registered domain ({days_old} days old)")
                    risk_score += 25
                    analysis_details["whois_analysis"] = {
                        "risk_score": 25,
                        "days_old": days_old
                    }
            except Exception as e:
                logger.error(f"Date parsing error: {e}")

        # Handle page content check
        if isinstance(page_text, Exception):
            logger.error(f"Page fetch error: {page_text}")
            page_text = ""
            
        phishing_keywords = ["password", "login", "update", "account", "bank", "verify", "suspend"]
        keyword_count = sum(page_text.lower().count(k) for k in phishing_keywords)
        
        if keyword_count > 5:
            threats.append(f"Suspicious page content ({keyword_count} phishing keywords)")
            risk_score += 15
            analysis_details["content_analysis"] = {
                "risk_score": 15,
                "keyword_count": keyword_count
            }

        # Final determination
        is_threat = risk_score > 60
        
        status = "🚨 THREAT" if is_threat else "✅ SAFE"
        logger.info(f"{status} | {url} | Risk: {risk_score}/100")
        
        return is_threat, risk_score, threats, analysis_details


detector: PhishingDetector  # Global type hint

@asynccontextmanager
async def lifespan(app: FastAPI):
    global detector
    detector = PhishingDetector()
    logger.info("🚀 PhishGuard Pro backend starting up...")
    yield
    await detector.close()
    logger.info("👋 PhishGuard Pro backend shutting down...")

app = FastAPI(
    title="PhishGuard Pro API",
    description="Advanced phishing detection backend with ML-powered analysis",
    version="1.0.0",
    lifespan=lifespan
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


@app.get("/")
async def root():
    return {
        "service": "PhishGuard Pro API",
        "version": "1.0.0",
        "status": "active",
        "endpoints": {
            "scan": "/api/scan",
            "statistics": "/api/statistics",
            "health": "/api/health",
            "demo": "/api/demo"
        }
    }

@app.post("/api/scan", response_model=URLScanResponse)
async def scan_url(request: URLScanRequest, req: Request):
    """Scan a URL for phishing threats."""
    start_time = datetime.now()
    url_str = str(request.url)
    client_ip = req.client.host
    
    try:
        # Rate limiting check
        if not detector.check_rate_limit(client_ip):
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please try again later."
            )
        
        # Validate URL format
        parsed = urlparse(url_str)
        if not parsed.scheme or not parsed.netloc:
            raise HTTPException(
                status_code=400,
                detail="Invalid URL format. Please provide a complete URL with scheme (http/https)."
            )
        
        # Perform analysis
        is_threat, risk_score, threats, analysis_details = await detector.analyze(url_str)

        # Update statistics
        scan_statistics["total_scanned"] += 1
        if is_threat:
            scan_statistics["threats_detected"] += 1
        else:
            scan_statistics["safe_sites"] += 1

        scan_time = (datetime.now() - start_time).total_seconds()

        return URLScanResponse(
            url=url_str,
            is_threat=is_threat,
            risk_score=risk_score,
            threats=threats,
            analysis_details=analysis_details,
            scan_time=scan_time
        )

    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Scan error for {url_str}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail="Internal scan error. Please try again."
        )

@app.get("/api/statistics", response_model=StatisticsResponse)
async def get_statistics():
    """Get scanning statistics."""
    return StatisticsResponse(
        total_scanned=scan_statistics["total_scanned"],
        threats_detected=scan_statistics["threats_detected"],
        safe_sites=scan_statistics["safe_sites"],
        active_since=scan_statistics["start_time"].isoformat()
    )

@app.get("/api/health")
async def health_check():
    """Health check endpoint."""
    uptime = datetime.now() - scan_statistics["start_time"]
    return {
        "status": "healthy",
        "timestamp": datetime.now().isoformat(),
        "uptime_seconds": uptime.total_seconds(),
        "version": "1.0.0",
        "ml_model_loaded": detector.model is not None
    }

@app.get("/api/demo")
async def demo_examples():
    """Get demo URLs for testing."""
    examples = [
        {
            "url": "https://google.com",
            "expected": "safe",
            "description": "Legitimate site"
        },
        {
            "url": "https://github.com",
            "expected": "safe",
            "description": "Popular development platform"
        },
        {
            "url": "http://192.168.1.1/login",
            "expected": "threat",
            "description": "IP address with login page"
        },
        {
            "url": "https://secure-account-verify-login-2024.tk",
            "expected": "threat",
            "description": "Suspicious domain patterns"
        }
    ]
    return {
        "examples": examples,
        "note": "Use these URLs for quick testing during demos",
        "rate_limit": "20 requests per minute per IP"
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "backend:app",
        host="127.0.0.1",
        port=8000,
        reload=True,
        log_level="info"
    )