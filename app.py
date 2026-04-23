import os
from flask import Flask, render_template, request, redirect, url_for, session, flash
from models import db, User, Ticket, AuditLog
from flask_bcrypt import Bcrypt
import re 
import base64, secrets

app = Flask(__name__)
app.secret_key = 'cheie_securizata_v2'

basedir = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(basedir, 'v2.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db.init_app(app)
bcrypt = Bcrypt(app)

with app.app_context():
    db.create_all()
    

@app.route('/')
def index():
    return "A"

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        email = request.form.get('email').strip()
        password = request.form.get('password')

        #VERIFICARE FORMAT EMAIL
        email_regex = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'
        if not re.match(email_regex, email):
            flash("Eroare: Adresa de email nu are un format valid!")
            return render_template('register.html')

        #LUNGIME MINIMA PAROLA 
        if len(password) < 8:
            flash("Eroare: Parola trebuie sa aiba cel putin 8 caractere!")
            return render_template('register.html')

        # Nu mai salvam parola in clar si generam un hash
        hashed_pw = bcrypt.generate_password_hash(password).decode('utf-8')
        
        new_user = User(
            email=email, 
            password_hash=hashed_pw, 
            role='USER'
        )
        
        try:
            db.session.add(new_user)
            db.session.commit()
            print(f"DEBUG: Utilizator nou creat: {email}")
            return redirect(url_for('login'))
        except:
            db.session.rollback()
            flash("Eroare: Acest email este deja inregistrat!")
            return render_template('register.html')

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        
        user = User.query.filter_by(email=email).first()

       #Nu spunem daca emailul sau parola e gresita pentru a preveni vulnerabilitatea 
       
        if user and bcrypt.check_password_hash(user.password_hash, password):
            session['user_id'] = user.id
            session['email'] = user.email
            return redirect(url_for('dashboard'))
        else:
            return "Eroare: Credentiale invalide!" 

    return render_template('login.html')

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', email=session.get('email'))

@app.route('/logout')
def logout():
    session.clear()
    flash("Te-ai deconectat cu succes.")
    return redirect(url_for('login'))


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form.get('email')
        user = User.query.filter_by(email=email).first()
        
        if user:
            data = f"{user.email}:{user.password_hash[:10]}"
            token = base64.b64encode(data.encode()).decode()
            
            link = url_for('reset_password', token=token, _external=True)
            return f"Link de resetare (unic): <a href='{link}'>{link}</a>"
        
        flash("Dacă email-ul exista, un link a fost generat.")
    return render_template('forgot_password.html')

@app.route('/reset-password/<token>', methods=['GET', 'POST'])
def reset_password(token):
    try:
        decoded_data = base64.b64decode(token.encode()).decode()
        email, old_hash_part = decoded_data.split(':')
        
        user = User.query.filter_by(email=email).first()
        
        if not user or user.password_hash[:10] != old_hash_part:
            flash("Eroare: Acest link a fost deja folosit sau este invalid!")
            return redirect(url_for('login'))

        if request.method == 'POST':
            new_password = request.form.get('password')
            if len(new_password) < 8:
                flash("Parola trebuie să aibă minim 8 caractere!")
                return render_template('reset_password.html', token=token)

            user.password_hash = bcrypt.generate_password_hash(new_password).decode('utf-8')
            db.session.commit()
            
            flash("Succes! Parola a fost schimbată. Link-ul vechi nu mai funcționează.")
            return redirect(url_for('login'))
            
        return render_template('reset_password.html', token=token)
    except:
        flash("Token invalid!")
        return redirect(url_for('login'))

@app.route('/create-ticket', methods=['GET', 'POST'])
def create_ticket():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        title = request.form.get('title')
        description = request.form.get('description')
        
        new_ticket = Ticket(
            title=title, 
            description=description, 
            owner_id=session['user_id']
        )
        db.session.add(new_ticket)
        db.session.commit()
        return redirect(url_for('my_tickets'))
        
    return render_template('create_ticket.html')

@app.route('/my-tickets')
def my_tickets():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_tickets = Ticket.query.filter_by(owner_id=session['user_id']).all()
    return render_template('my_tickets.html', tickets=user_tickets)

@app.route('/ticket/<int:ticket_id>')
def view_ticket(ticket_id):
    if 'user_id' not in session:
        return redirect(url_for('login'))

    ticket = Ticket.query.get_or_404(ticket_id)
    
    if ticket.owner_id != session['user_id']:
        flash("Acces neautorizat! Nu poți vedea tichetele altor utilizatori.")
        return redirect(url_for('dashboard'))

    return render_template('view_ticket.html', ticket=ticket)


if __name__ == '__main__':
    app.run(debug=True)