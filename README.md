# Mobile Application Risk Analyzer

A web-based tool that helps users check the safety of Android applications before installation by analyzing their permission requests.

## 🎯 Features

- **APK Upload & Analysis**: Upload Android APK files for instant security analysis
- **Risk Classification**: Three-level risk assessment (Low, Medium, High)
- **Permission Analysis**: Detailed breakdown of app permissions
- **User-Friendly Interface**: Clean, relaxing UI with smooth animations
- **Instant Results**: Real-time analysis and visual risk indicators
- **Educational Tool**: Clear explanations of what each permission means

## 🚀 Getting Started

### Prerequisites

- Python 3.8 or higher
- pip (Python package manager)

### Installation

1. Clone or download this repository

2. Navigate to the project directory:

```bash
cd "Mobile Application Risk Analyser using Static Analysis"
```

3. Install required dependencies:

```bash
pip install -r requirements.txt
```

### Running the Application

1. Start the Flask server:

```bash
python app.py
```

2. Open your web browser and navigate to:

```
http://localhost:5000
```

3. Upload an APK file and click "Analyze App Safety"

## 📁 Project Structure

```
Mobile Application Risk Analyser using Static Analysis/
│
├── app.py                      # Main Flask application
├── apk_analyzer.py             # APK analysis module
├── risk_classifier.py          # Risk classification logic
├── requirements.txt            # Python dependencies
├── README.md                   # This file
│
├── templates/                  # HTML templates
│   ├── index.html             # Main page
│   └── about.html             # About page
│
├── static/                    # Static files
│   ├── css/
│   │   └── style.css         # Stylesheet
│   └── js/
│       └── script.js         # JavaScript logic
│
└── uploads/                   # Temporary upload folder (auto-created)
```

## 🛡️ Risk Categories

### Low Risk (Green)

Apps that only request essential permissions needed for their core functionality.

- Example: A maps app requesting location access

### Medium Risk (Yellow)

Apps requesting some permissions that may not be strictly necessary.

- Example: A flashlight app requesting microphone access

### High Risk (Red)

Apps requesting multiple sensitive permissions that could pose security risks.

- Example: A puzzle game requesting SMS, contacts, and location access

## 🔒 How It Works

1. **Upload**: User uploads an Android APK file
2. **Extract**: System extracts the AndroidManifest.xml from the APK
3. **Analyze**: Permissions are identified and categorized
4. **Classify**: Risk level is determined based on permission types and combinations
5. **Report**: User receives a comprehensive safety report with recommendations

## 🧪 Testing

To test the application:

1. Use a sample APK file (you can download free APK files from trusted sources)
2. Upload it through the web interface
3. Review the analysis results

**Note**: The current prototype uses simplified permission detection. For production use, consider integrating the `androguard` library for complete APK parsing.

## 🔮 Future Enhancements

- Machine learning model for malware detection
- Integration with VirusTotal API
- Code analysis (not just permissions)
- Comparison with similar apps
- Historical analysis tracking
- API for automated scanning

## 📚 Technologies Used

- **Backend**: Python, Flask
- **Frontend**: HTML5, CSS3, JavaScript
- **Analysis**: Static analysis of APK permissions
- **Design**: Responsive, mobile-friendly UI

## ⚠️ Important Notes

- This tool analyzes requested permissions only - it does not detect all types of malware
- Always download apps from trusted sources like Google Play Store
- A low-risk rating doesn't guarantee an app is 100% safe
- Use this tool as one part of your security practices

## 🎓 Academic Context

This project was developed as a Final Year Project for Bachelor of Information Technology in Computer Systems Security (BCSS). It demonstrates the application of:

- Static analysis techniques
- Web application development
- Security risk assessment
- User interface design principles

## 📄 License

This project is for educational purposes.

## 👨‍💻 Author

Developed as part of Final Year Project
IPB49804 Final Year Project 1

## 🤝 Contributing

This is an academic project, but suggestions and improvements are welcome!

## 📧 Support

For questions or issues, please refer to the documentation or contact your project supervisor.

---

**Stay Safe, Stay Secure! 🔒**
