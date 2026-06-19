"""
Mobile Application Risk Analyzer - Main Flask Application
"""
from flask import Flask, render_template, request, jsonify
from werkzeug.utils import secure_filename
import os
from apk_analyzer import APKAnalyzer
from risk_classifier import RiskClassifier

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
app.config['MAX_CONTENT_LENGTH'] = 200 * 1024 * 1024  # 200MB max file size
app.config['ALLOWED_EXTENSIONS'] = {'apk'}

# Create upload folder if it doesn't exist
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Initialize the risk classifier
risk_classifier = RiskClassifier()

def allowed_file(filename):
    """Check if the uploaded file is an APK"""
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in app.config['ALLOWED_EXTENSIONS']

@app.route('/')
def index():
    """Render the main page"""
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze():
    """Analyze the uploaded APK file"""
    try:
        # Check if file was uploaded
        if 'apk_file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        
        file = request.files['apk_file']
        
        # Check if file was selected
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        
        # Check if file is an APK
        if not allowed_file(file.filename):
            return jsonify({'error': 'Only APK files are allowed'}), 400
        
        # Save the file
        filename = secure_filename(file.filename)
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        
        # Analyze the APK
        analyzer = APKAnalyzer(filepath)
        analysis_result = analyzer.analyze()

        # If analysis failed, return a clear error to the frontend
        if not analysis_result.get('success'):
            error_msg = analysis_result.get('error', 'Could not analyze the APK file')
            # Log on server for debugging
            app.logger.error(f"APK analysis failed: {error_msg}")

            # Clean up the uploaded file
            os.remove(filepath)

            return jsonify({'error': error_msg}), 400
        
        # Classify the risk using successful analysis result
        risk_result = risk_classifier.classify(analysis_result)
        
        # Clean up the uploaded file
        os.remove(filepath)
        
        return jsonify(risk_result)
    
    except Exception as e:
        return jsonify({'error': f'Analysis failed: {str(e)}'}), 500

@app.route('/about')
def about():
    """Render the about page"""
    return render_template('about.html')

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
