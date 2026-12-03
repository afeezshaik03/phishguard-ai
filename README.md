
# 🛡️ PhishGuard AI
### AI-Powered Real-Time Phishing Detection System

<div align="center">

# 👋 Hi, I'm Shaik Afeez

### 🛡️ Cybersecurity Engineer | AI & ML Enthusiast | BTech CSE

[![GitHub](https://img.shields.io/badge/GitHub-Follow-black?style=for-the-badge&logo=github)](https://github.com/afeezshaik03)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=for-the-badge&logo=linkedin)](https://linkedin.com/in/YOUR-LINKEDIN)
[![Email](https://img.shields.io/badge/Email-Contact-red?style=for-the-badge&logo=gmail)](mailto:YOUR-EMAIL)

</div>

---

## 🚀 About Me

> Final-year BTech Computer Science student specializing in AI-powered Cybersecurity.
> Building real-world security tools to protect users from phishing attacks.

- 🎓 BTech Computer Science & Engineering — 4th Year
- 🛡️ Passionate about Cybersecurity, Threat Intelligence & SOC Operations
- 🤖 Building AI systems that solve real security problems
- 🌍 Based in Warangal, Telangana, India
- 💼 Open to Cybersecurity, SOC Analyst & ML Engineer opportunities

---

## 🏆 Featured Project — PhishGuard AI

<div align="center">

### 🛡️ Real-Time Phishing Detection System

![Python](https://img.shields.io/badge/Python-3.11-blue?style=flat-square&logo=python)
![Machine Learning](https://img.shields.io/badge/ML-96.4%25_Accuracy-brightgreen?style=flat-square)
![Flask](https://img.shields.io/badge/Backend-Flask-red?style=flat-square&logo=flask)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-orange?style=flat-square&logo=streamlit)
![Browser Extension](https://img.shields.io/badge/Browser-Chrome_Extension-yellow?style=flat-square&logo=googlechrome)

</div>

> An end-to-end AI-powered cybersecurity system that detects phishing websites in real time using Machine Learning and Threat Intelligence.

### 🔑 Key Features

- 🧠 **Machine Learning Model** — Random Forest trained on 549,346 URLs with 96.4% accuracy.
- 🌐 **Browser Extension** — Chrome and Brave extension for automatic URL scanning.
- 🚨 **4-Level Alert System** — Color-coded notifications: Safe, Low, Suspicious, and Dangerous.
- 📊 **SOC Dashboard** — Streamlit dashboard with charts, IOC tracking, and alert logs.
- 🔍 **Threat Intelligence** — VirusTotal API integration for additional URL analysis.
- ⚡ **Real-Time Detection** — Fast phishing prediction through Flask REST API.

---

## 🏗️ System Architecture

```text
             User Visits Website
                     |
                     v
           Chrome / Brave Extension
                     |
                     v
              Flask REST API
                     |
          +----------+----------+
          |                     |
          v                     v
   Machine Learning       VirusTotal API
   Random Forest          Threat Intelligence
          |                     |
          +----------+----------+
                     |
                     v
           Phishing Risk Analysis
                     |
                     v
        Safe / Low / Suspicious / Dangerous
                     |
          +----------+----------+
          |                     |
          v                     v
    Browser Alert         SOC Dashboard
                          Streamlit
```

---

## 🛠️ Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Scikit-learn | Machine Learning model |
| Random Forest | Phishing URL classification |
| Flask | REST API backend |
| Streamlit | Security monitoring dashboard |
| JavaScript | Browser extension |
| HTML & CSS | Extension interface |
| SQLite | Database management |
| VirusTotal API | Threat intelligence |
| Git & GitHub | Version control |

---

## 📂 Project Components

- `app.py` — Flask backend API
- `features.py` — URL feature extraction
- `database.py` — Database operations
- `virustotal.py` — VirusTotal API integration
- `background.js` — Browser extension background script
- `content.js` — URL scanning and browser interaction
- `popup.html` — Extension popup interface
- `popup.js` — Popup functionality
- `popup.css` — Popup styling
- `manifest.json` — Browser extension configuration
- `dashboard app.py` — Streamlit dashboard

---

## ⚙️ Installation & Setup

### 1. Clone the Repository

```bash
git clone https://github.com/afeezshaik03/phishguard-ai.git
cd phishguard-ai
```

### 2. Create a Virtual Environment

```bash
python3 -m venv .venv
```

### 3. Activate the Environment

For macOS / Linux:

```bash
source .venv/bin/activate
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Run the Flask API

```bash
python app.py
```

### 6. Run the Streamlit Dashboard

In a new terminal:

```bash
streamlit run "dashboard app.py"
```

---

## 🌐 Browser Extension Setup

1. Open Google Chrome.
2. Navigate to `chrome://extensions/`.
3. Enable **Developer Mode**.
4. Click **Load unpacked**.
5. Select the browser extension folder from the repository.
6. The PhishGuard AI extension will be installed.

---

## 📊 Machine Learning Performance

| Metric | Value |
|---|---|
| Algorithm | Random Forest |
| Training Dataset | 549,346 URLs |
| Accuracy | 96.4% |
| Prediction | Real-Time URL Classification |

*Performance figures are based on the reported model results.*

---

## 🔮 Future Enhancements

- [ ] Improve phishing detection accuracy
- [ ] Add more threat intelligence sources
- [ ] Enhance the browser extension UI
- [ ] Implement advanced SOC monitoring
- [ ] Add automated threat reporting
- [ ] Deploy the application to a cloud platform

---

## 👨‍💻 Author

**Shaik Afeez**

Cybersecurity Engineer | AI & ML Enthusiast | BTech CSE

- GitHub: [@afeezshaik03](https://github.com/afeezshaik03)

---

## ⭐ Support

If you find this project useful, please consider giving it a ⭐ on GitHub.

---

<div align="center">

### 🛡️ PhishGuard AI
**Securing the Web, One URL at a Time.**

</div>
