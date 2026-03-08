from flask import Flask, render_template, request, redirect, url_for
import numpy as np
import joblib
import re
import sqlite3
import pandas as pd

app = Flask(__name__)

model = joblib.load("Models/dataset2/bin_vot.sav")
scaler = joblib.load("Models/dataset2/binary_scaler.sav")
multi_model = joblib.load("Models/dataset2/xgb_multi.sav")
multi_scaler = joblib.load("Models/dataset2/scaler.sav")


@app.route("/predict", methods=["POST"])
def predict():
    int_features = [float(x) for x in request.form.values()]
    final_input = np.array(int_features).reshape(1, -1)
    X_scaled = scaler.transform(final_input)

    # Binary Prediction
    pred = int(model.predict(X_scaled)[0])
    confidence = round(model.predict_proba(X_scaled)[0][pred] * 100, 2)
    
    # Get probabilities for both classes
    probabilities = model.predict_proba(X_scaled)[0]
    attack_prob = round(probabilities[0] * 100, 2)
    normal_prob = round(probabilities[1] * 100, 2)

    # Label mapping for binary classification
    binary_mapping = {
        0: "Attack",
        1: "Normal"
    }
    output = binary_mapping.get(pred, "Unknown")
    
    # If binary prediction is Attack (0), use multi-class model to classify attack type
    attack_type = None
    attack_type_confidence = None
    attack_type_probabilities = None
    
    if pred == 0:
        # Use multi-class model for attack type classification
        X_multi_scaled = multi_scaler.transform(final_input)
        attack_type_pred = int(multi_model.predict(X_multi_scaled)[0])
        attack_type_confidence = round(multi_model.predict_proba(X_multi_scaled)[0][attack_type_pred] * 100, 2)
        attack_type_probabilities = multi_model.predict_proba(X_multi_scaled)[0]
        
        # Attack type mapping
        attack_type_mapping = {
            0: "Exploits",
            1: "Fuzzers",
            2: "DoS",
            3: "Falsification",
            4: "Shellcode",
            5: "Worms"
        }
        attack_type = attack_type_mapping.get(attack_type_pred, "Unknown")
    
    # Store input features for display
    features = {name: value for name, value in request.form.items()}
    
    return render_template("result.html", 
                         output=output, 
                         confidence=confidence,
                         attack_prob=attack_prob,
                         normal_prob=normal_prob,
                         attack_type=attack_type,
                         attack_type_confidence=attack_type_confidence,
                         attack_type_probabilities=attack_type_probabilities,
                         features=features)



@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "GET":
        return render_template("signup.html")
    else:
        username = request.form.get('user','')
        name = request.form.get('name','')
        email = request.form.get('email','')
        number = request.form.get('mobile','')
        password = request.form.get('password','')

        # Server-side validation
        username_pattern = r'^.{6,}$'
        name_pattern = r'^[A-Za-z ]{3,}$'
        email_pattern = r'^[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}$'
        mobile_pattern = r'^[6-9][0-9]{9}$'
        password_pattern = r'^(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{8,}$'

        if not re.match(username_pattern, username):
            return render_template("signup.html", message="Username must be at least 6 characters.")
        if not re.match(name_pattern, name):
            return render_template("signup.html", message="Full Name must be at least 3 letters, only letters and spaces allowed.")
        if not re.match(email_pattern, email):
            return render_template("signup.html", message="Enter a valid email address.")
        if not re.match(mobile_pattern, number):
            return render_template("signup.html", message="Mobile must start with 6-9 and be 10 digits.")
        if not re.match(password_pattern, password):
            return render_template("signup.html", message="Password must be at least 8 characters, with an uppercase letter, a number, and a lowercase letter.")

        con = sqlite3.connect('signup.db')
        cur = con.cursor()
        cur.execute("SELECT 1 FROM info WHERE user = ?", (username,))
        if cur.fetchone():
            con.close()
            return render_template("signup.html", message="Username already exists. Please choose another.")
        
        cur.execute("insert into `info` (`user`,`name`, `email`,`mobile`,`password`) VALUES (?, ?, ?, ?, ?)",(username,name,email,number,password))
        con.commit()
        con.close()
        return redirect(url_for('login'))

@app.route("/signin", methods=["GET", "POST"])
def signin():
    if request.method == "GET":
        return render_template("signin.html")
    else:
        mail1 = request.form.get('user','')
        password1 = request.form.get('password','')
        con = sqlite3.connect('signup.db')
        cur = con.cursor()
        cur.execute("select `user`, `password` from info where `user` = ? AND `password` = ?",(mail1,password1,))
        data = cur.fetchone()

        if data == None:
            return render_template("signin.html", message="Invalid username or password.")    

        elif mail1 == 'admin' and password1 == 'admin':
            return render_template("home.html")

        elif mail1 == str(data[0]) and password1 == str(data[1]):
            return render_template("home.html")
        else:
            return render_template("signin.html", message="Invalid username or password.")

@app.route('/')
def index():
	return render_template('index.html')

@app.route('/home')
def home():
	return render_template('home.html')

@app.route("/graphs1")
def graphs1():
    return render_template("graphs1.html")

@app.route("/graphs2")
def graphs2():
    return render_template("graphs2.html")

@app.route('/logon')
def logon():
	return render_template('signup.html')

@app.route('/login')
def login():
	return render_template('signin.html')


if __name__ == "__main__":
    app.run(debug=False)
