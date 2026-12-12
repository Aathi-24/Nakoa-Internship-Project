# Nakoa Internship Projects

A collection of cybersecurity and threat intelligence projects developed during my internship at **Nakoa Technologies pvt ltd**. This repository focuses on IP reputation analysis, threat scoping, and automated security checking tools.

---

## 📂 Repository Structure

### 1. `IP Threat Scope`
* **Overview:** A threat intelligence and scoping utility designed to analyze IP addresses for potential security risks, geolocation, and threat indicators.
* **Key Features:**
  * Evaluates IP metadata and network reputation.
  * Helps security analysts assess the scope of suspicious network activity.

### 2. `IP_Reputation_Checker` (Initial Version)
* **Overview:** The foundational version of the IP Reputation Checker tool.
* **Key Features:**
  * Queries threat intelligence databases/APIs to check if an IP address is flagged as malicious.
  * Outputs basic reputation scores and abuse reports.

### 3. `IP_Reputation_Checker_v3`
* **Overview:** An enhanced iteration of the reputation checker with improved data parsing, expanded threat lookups, and refined reporting.
* **Key Features:**
  * Supports deeper inspection and structured output formatting.
  * Improved error handling and multi-source reputation checks.

### 4. `IP_Reputation_Checker_v4_Automated`
* **Overview:** The latest automated version of the IP Reputation Checker, built to streamline bulk IP analysis and continuous monitoring without manual intervention.
* **Key Features:**
  * Automates IP ingestion, reputation lookups, and report generation.
  * *(A packaged archive `IP_Reputation_Checker_v4_Automated.zip` is also included for quick download and deployment.)*

---

## 🚀 Getting Started

### Prerequisites
* Ensure you have the required runtime environment installed (e.g., **Python 3.x** or **Node.js**, depending on the project subfolder).
* Valid API keys for any integrated threat intelligence services (e.g., **AbuseIPDB**, **VirusTotal**, **IPinfo**).

### Installation & Usage
1. **Clone the repository:**
   ```bash
   git clone https://github.com
   cd Nakoa-Internship-Project
   ```

2. **Navigate to the desired project folder:**
   ```bash
   cd IP_Reputation_Checker_v4_Automated
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

4. **Configure API Keys & Run:**
   * Add your threat intelligence API keys to the configuration file or environment variables (`.env`).
   * Run the main script:
     ```bash
     python main.py
     ```

---

## 🛠️ Tech Stack & Concepts
* **Domain:** Cybersecurity, Threat Intelligence, Network Security
* **Tools & APIs:** IP Reputation Lookup APIs (e.g., AbuseIPDB, VirusTotal), Automation Scripts

---

## 📄 License
This project is open-source and available under the [MIT License](LICENSE).
