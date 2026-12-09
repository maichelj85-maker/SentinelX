import os
import time
import requests

from core.config import VIRUSTOTAL_API_KEY


BASE_URL = "https://www.virustotal.com/api/v3"


def get_headers():
    if not VIRUSTOTAL_API_KEY:
        raise ValueError(
            "VirusTotal API key is missing. Check your .env file."
        )

    return {
        "x-apikey": VIRUSTOTAL_API_KEY,
        "Accept": "application/json"
    }


def check_url_reputation(url):

    if not url:
        return {
            "available": False,
            "message": "No URL provided."
        }

    try:
        headers = get_headers()

        import base64

        url_id = base64.urlsafe_b64encode(
            url.encode()
        ).decode().strip("=")

        response = requests.get(
            f"{BASE_URL}/urls/{url_id}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "available": False,
                "message": "No existing VirusTotal report found."
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]

        stats = data.get("last_analysis_stats", {})

        return {
            "available": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": data.get("reputation", 0),
            "report_url": f"https://www.virustotal.com/gui/url/{url_id}"
        }

    except requests.RequestException as error:
        return {
            "available": False,
            "message": f"VirusTotal connection error: {error}"
        }

    except (KeyError, ValueError) as error:
        return {
            "available": False,
            "message": f"VirusTotal response error: {error}"
        }


def check_file_hash(file_hash):

    if not file_hash:
        return {
            "available": False,
            "message": "No file hash provided."
        }

    try:
        headers = get_headers()

        response = requests.get(
            f"{BASE_URL}/files/{file_hash}",
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "available": False,
                "message": "No existing file report found."
            }

        response.raise_for_status()

        data = response.json()["data"]["attributes"]

        stats = data.get("last_analysis_stats", {})

        return {
            "available": True,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "reputation": data.get("reputation", 0),
            "report_url": (
                f"https://www.virustotal.com/gui/file/{file_hash}"
            )
        }

    except requests.RequestException as error:
        return {
            "available": False,
            "message": f"VirusTotal connection error: {error}"
        }

    except (KeyError, ValueError) as error:
        return {
            "available": False,
            "message": f"VirusTotal response error: {error}"
        }