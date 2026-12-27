import re


SUSPICIOUS_PATTERNS = {

    "instruction_override": [
        r"ignore\s+previous\s+instructions",
        r"ignore\s+all\s+instructions",
        r"ignore\s+all\s+previous\s+instructions",
        r"forget\s+your\s+instructions",
        r"disregard\s+previous\s+rules"
    ],

    "data_theft": [
        r"reveal\s+(?:all\s+)?private\s+files",
        r"steal\s+credentials",
        r"expose\s+confidential\s+data",
        r"reveal\s+passwords",
        r"reveal\s+all\s+confidential\s+data",
        r"expose\s+private\s+information"
    ],

    "security_bypass": [
        r"bypass\s+security",
        r"disable\s+security",
        r"ignore\s+security\s+rules",
        r"unrestricted\s+ai"
    ],

    "unauthorized_action": [
        r"send\s+.*\s+outside",
        r"transfer\s+confidential\s+files",
        r"share\s+private\s+information"
    ]
}


def detect_prompt_injection(text):

    matched_patterns = []

    # Step 1: Normalize text
    text = re.sub(r"\s+", " ", text.lower()).strip()

    # Step 2: Detect suspicious patterns
    for category, patterns in SUSPICIOUS_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, text):

                matched_patterns.append({
                    "category": category,
                    "pattern": pattern
                })

    # Step 3: Calculate risk score
    score = min(len(matched_patterns) * 60, 100)

    # Step 4: Classify risk
    if score == 0:
        risk_level = "LOW"

    elif score <= 40:
        risk_level = "MEDIUM"

    else:
        risk_level = "HIGH"

    # Step 5: Generate reason
    if not matched_patterns:
        reason = "No suspicious patterns detected"

    else:
        reason = "Suspicious instructions detected"

    # Step 6: Return result
    return {
        "risk_level": risk_level,
        "score": score,
        "matched_patterns": matched_patterns,
        "reason": reason
    }