def detect_threats(password):

    threats = []

    if password.lower() in ["password", "123456", "admin", "qwerty"]:
        threats.append("Password is extremely common.")

    if len(password) < 8:
        threats.append("Password is too short.")

    return threats