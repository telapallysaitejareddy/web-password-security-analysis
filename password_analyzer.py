from zxcvbn import zxcvbn
import math


# -------- ENTROPY CALCULATOR --------

def calculate_entropy(password):

    charset = 0

    if any(c.islower() for c in password):
        charset += 26

    if any(c.isupper() for c in password):
        charset += 26

    if any(c.isdigit() for c in password):
        charset += 10

    if any(not c.isalnum() for c in password):
        charset += 32

    if charset == 0:
        return 0

    entropy = len(password) * math.log2(charset)

    return round(entropy, 2)


# -------- PASSWORD ANALYZER --------

def analyze_password(password):

    result = zxcvbn(password)

    entropy = calculate_entropy(password)

    return {
        "strength": result["score"],
        "crack_time": result["crack_times_display"]["offline_fast_hashing_1e10_per_second"],
        "suggestions": result["feedback"]["suggestions"],
        "entropy": entropy
    }