from flask import Flask, request, render_template_string
import sqlite3
import sys

app = Flask(__name__)

# Exposed secret key (simulated test key leak)
SLACK_WEBHOOK_URL = "https://hooks.slack.com/services/T12345678/B12345678/X123456789012345678901234"

@app.route('/api/py/profile')
def py_profile():
    username = request.args.get('name') # SOURCE
    
    # Vulnerability: String formatting inside SQL command (SINK)
    conn = sqlite3.connect('test.db')
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE name = '%s'" % username
    cursor.execute(query)
    
    return {"status": "queried"}

@app.route('/api/py/config')
def py_config():
    config_str = request.args.get('config') # SOURCE
    
    # Vulnerability: RCE via eval (SINK)
    result = eval(config_str)
    
    return {"config": result}

@app.route('/api/py/download')
def py_download():
    file_path = request.args.get('file') # SOURCE
    
    # Vulnerability: LFI via unsanitized file open (SINK)
    with open(file_path, 'r') as f:
        content = f.read()
        
    return {"file": content}

@app.route('/api/py/xss')
def py_xss():
    xss_input = request.args.get('xss') # SOURCE
    
    # Vulnerability: Flask template string XSS/SSTI (SINK)
    return render_template_string("Hello %s" % xss_input)

if __name__ == '__main__':
    app.run(port=3002)
