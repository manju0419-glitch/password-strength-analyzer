#  Password Strength Analyzer

A Python-based Password Strength Analyzer that evaluates password security using entropy calculation, pattern detection, and common-password checking. It includes a Flask-powered web interface, a command-line interface (CLI), and a secure password generator.

##  Features

- **Password Strength Analysis** – Evaluates password strength on a 0–100 scale.
- **Entropy Calculation** – Estimates password randomness in bits.
- **Pattern Detection** – Identifies repeated characters, sequences, and keyboard patterns.
- **Common Password Detection** – Checks against a list of commonly used passwords.
- **Crack Time Estimation** – Provides an approximate offline guessing-time estimate.
- **Password Generator** – Generates random passwords using Python's secure random module.
- **Web Interface** – Simple interface to analyze and generate passwords.
- **Command-Line Interface** – Run password analysis directly from the terminal.

##  Technologies Used

- Python
- Flask
- HTML5
- CSS3
- JavaScript
- Git and GitHub

##  Project Structure

```text
password-strength-analyzer/
│
├── app.py
├── analyzer.py
├── cli.py
├── common_passwords.txt
├── README.md
├── .gitignore
│
├── templates/
│   └── index.html
│
└── static/
    ├── css/
    │   └── style.css
    │
    └── js/
        └── Scripts.js
```

##  Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/manju0419-glitch/password-strength-analyzer.git
```

### 2. Navigate to the Project Folder

```bash
cd password-strength-analyzer
```

### 3. Create a Virtual Environment (Recommended)

```bash
python -m venv venv
```

Activate it on Windows:

```bash
venv\Scripts\activate
```

### 4. Install Dependencies

```bash
pip install flask
```

### 5. Run the Web Application

```bash
python app.py
```

Open your browser and visit:

```text
http://127.0.0.1:5000
```

##  Command-Line Usage

To run the command-line version:

```bash
python cli.py
```

##  API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Opens the web interface |
| GET | `/health` | Checks application status |
| POST | `/analyze` | Analyzes a password |
| GET | `/generate` | Generates a random password |

### Example API Request

**POST** `/analyze`

```json
{
  "password": "ExamplePassword123!"
}
```

##  Security Considerations

- Uses Python's `secrets` module for secure password generation.
- Passwords are not intentionally stored or logged by the application.
- Crack-time estimates are approximate and depend on the assumptions used.
- This project is intended for educational and demonstration purposes, not as a substitute for a professional password-security audit.

##  Future Improvements

- More advanced password pattern detection.
- Improved password security recommendations.
- Additional analysis features.
- Enhanced user interface and accessibility.

##  Author

**Manjunath S Arkachar**

GitHub: [@manju0419-glitch](https://github.com/manju0419-glitch)

---

⭐ If you find this project useful, consider giving the repository a star!
