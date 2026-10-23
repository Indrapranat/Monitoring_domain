from werkzeug.security import generate_password_hash

password = "passwordsaya"
hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
print(f"Generated Hash: {hashed_password}")
