FAILED_LOGIN = "FAILED_LOGIN"
SUCCESS_LOGIN = "SUCCESS_LOGIN"

RULES = {
    "brute_force": {
        "threshold": 5,
        "indicator": FAILED_LOGIN
    },
    "suspicious_success": {
        "indicator": SUCCESS_LOGIN
    }
}
