
import ipaddress
from urllib.parse import urlparse


def analyse_url(url):

    result = urlparse(url)

    warnings = []
    explanations = []
    score = 0

    # Validate URL
    if result.scheme not in ["http", "https"] or not result.hostname:
        return {
            "valid": False,
            "message": "Invalid URL. Enter a complete HTTP or HTTPS URL."
        }

    hostname = result.hostname.lower()
    full_path = (result.path + result.query).lower()

    # 1. Check whether hostname is an IP address
    try:
        ipaddress.ip_address(hostname)

        warnings.append("URL uses an IP address instead of a domain name")
        explanations.append(
            "Websites accessed through IP addresses may be harder "
            "to identify than websites using recognisable domain names."
        )
        score += 1

    except ValueError:
        pass

    # 2. Check number of subdomains
    domain_parts = hostname.split(".")

    if len(domain_parts) >= 5:
        warnings.append(
            "URL contains an unusually large number of subdomain levels"
        )
        explanations.append(
            "Multiple subdomain levels can make a URL difficult to read "
            "and may be used to disguise the actual website identity."
        )
        score += 1

    # 3. Check URL length
    if len(url) > 75:
        warnings.append("URL is unusually long")
        explanations.append(
            "Long URLs can contain complex paths or parameters. "
            "Length alone does not indicate a threat."
        )
        score += 1

    # 4. Check HTTPS
    if result.scheme != "https":
        warnings.append("URL does not use HTTPS")
        explanations.append(
            "The connection does not use HTTPS encryption. "
            "Information exchanged with the website may not be protected "
            "in transit."
        )
        score += 1

    # 5. Check suspicious keywords
    suspicious_words = [
        "login",
        "verify",
        "update",
        "secure",
        "account"
    ]

    for word in suspicious_words:
        if word in full_path:
            warnings.append("Suspicious keyword found: " + word)
            explanations.append(
                "The keyword '" + word + "' appears in the URL. "
                "Such words can appear in legitimate websites too, "
                "so the full URL should be checked."
            )
            score += 1

    # 6. Check for @ symbol
    if "@" in result.netloc:
        warnings.append("URL contains an @ symbol")
        explanations.append(
            "The @ symbol in a URL can make the actual destination "
            "hostname less obvious to readers."
        )
        score += 1

    # 7. Determine severity
    if score >= 3:
        severity = "High"
        summary = (
            "Multiple suspicious indicators were detected. "
            "Treat this URL with caution."
        )
        recommendation = (
            "Avoid entering personal information until the website "
            "has been independently verified."
        )

    elif score >= 1:
        severity = "Medium"
        summary = (
            "Some suspicious indicators were detected. "
            "Further verification is recommended."
        )
        recommendation = (
            "Check the website's identity and verify the URL "
            "before interacting with it."
        )

    else:
        severity = "Low"
        summary = (
            "No suspicious indicators were detected by the current checks."
        )
        recommendation = (
            "Continue to follow normal browsing precautions. "
            "A low score does not guarantee that a website is safe."
        )

    # 8. Return analysis results
    return {
        "valid": True,
        "url": url,
        "hostname": hostname,
        "scheme": result.scheme,
        "path": result.path,
        "score": score,
        "severity": severity,
        "warnings": warnings,
        "explanations": explanations,
        "summary": summary,
        "recommendation": recommendation
    }


if __name__ == "__main__":

    url = input("Enter a URL: ")

    analysis = analyse_url(url)

    print("\n----- CYBERSHIELD URL ANALYSIS -----")

    if not analysis["valid"]:
        print(analysis["message"])

    else:
        print("URL:", analysis["url"])
        print("Hostname:", analysis["hostname"])
        print("Scheme:", analysis["scheme"])
        print("Risk Score:", analysis["score"])
        print("Severity:", analysis["severity"])

        print("\nSummary:")
        print(analysis["summary"])

        print("\nDetected Indicators:")

        if analysis["warnings"]:
            for warning, explanation in zip(
                analysis["warnings"],
                analysis["explanations"]
            ):
                print("-", warning)
                print("  Explanation:", explanation)
        else:
            print("No suspicious indicators detected.")

        print("\nRecommendation:")
        print(analysis["recommendation"])
