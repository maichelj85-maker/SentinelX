from core.database import save_scan


def store_url_result(result):
    return save_scan(
        scan_type="URL",
        target=result["target"],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        status="Completed",
        details=" | ".join(result["findings"])
    )


def store_email_result(result):
    return save_scan(
        scan_type="EMAIL",
        target=result["sender"],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        status="Completed",
        details=" | ".join(result["findings"])
    )


def store_file_result(result):
    return save_scan(
        scan_type="FILE",
        target=result["file_name"],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        status="Completed",
        details=" | ".join(result["findings"])
    )