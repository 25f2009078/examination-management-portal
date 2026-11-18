from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from functools import wraps
from datetime import datetime

app = Flask(__name__)
app.secret_key = "akshitbhatia123"
DB = "emp.db"

def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con

def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','examiner','student')),
      department TEXT DEFAULT '', status TEXT DEFAULT 'approved');
    CREATE TABLE IF NOT EXISTS courses(
      id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
      description TEXT, status TEXT DEFAULT 'Active');
    CREATE TABLE IF NOT EXISTS exams(
      id INTEGER PRIMARY KEY AUTOINCREMENT, course_id INTEGER NOT NULL, name TEXT NOT NULL,
      exam_type TEXT NOT NULL, duration INTEGER NOT NULL, max_marks INTEGER NOT NULL,
      booking_start TEXT, booking_end TEXT, status TEXT DEFAULT 'Draft',
      FOREIGN KEY(course_id) REFERENCES courses(id));
    CREATE TABLE IF NOT EXISTS rubrics(
      id INTEGER PRIMARY KEY AUTOINCREMENT, exam_id INTEGER NOT NULL, criterion TEXT NOT NULL,
      max_marks INTEGER NOT NULL, weightage REAL DEFAULT 1, description TEXT,
      FOREIGN KEY(exam_id) REFERENCES exams(id) ON DELETE CASCADE);
    CREATE TABLE IF NOT EXISTS slots(
      id INTEGER PRIMARY KEY AUTOINCREMENT, exam_id INTEGER NOT NULL, examiner_id INTEGER NOT NULL,
      date TEXT NOT NULL, start_time TEXT NOT NULL, end_time TEXT NOT NULL,
      capacity INTEGER NOT NULL, status TEXT DEFAULT 'Available',
      FOREIGN KEY(exam_id) REFERENCES exams(id), FOREIGN KEY(examiner_id) REFERENCES users(id));
    CREATE TABLE IF NOT EXISTS bookings(
      id INTEGER PRIMARY KEY AUTOINCREMENT, student_id INTEGER NOT NULL, slot_id INTEGER NOT NULL,
      booked_at TEXT DEFAULT CURRENT_TIMESTAMP, status TEXT DEFAULT 'Booked',
      UNIQUE(student_id, slot_id),
      FOREIGN KEY(student_id) REFERENCES users(id), FOREIGN KEY(slot_id) REFERENCES slots(id));
    CREATE TABLE IF NOT EXISTS evaluations(
      id INTEGER PRIMARY KEY AUTOINCREMENT, booking_id INTEGER UNIQUE NOT NULL, marks REAL NOT NULL,
      remarks TEXT, published INTEGER DEFAULT 0,
      FOREIGN KEY(booking_id) REFERENCES bookings(id));
    """)
    admin = con.execute("SELECT id FROM users WHERE role='admin'").fetchone()
    if not admin:
        con.execute("INSERT INTO users(name,email,password,role,status) VALUES(?,?,?,'admin','approved')",
                    ("System Admin","admin@emp.com",generate_password_hash("Admin@123")))
    con.commit()
    con.close()

def login_required(fn):
    @wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("uid"):
            return redirect(url_for("login"))
        return fn(*a, **kw)
    return wrapper

def roles(*allowed):
    def deco(fn):
        @wraps(fn)
        @login_required
        def wrapper(*a, **kw):
            if session.get("role") not in allowed: abort(403)
            return fn(*a, **kw)
        return wrapper
    return deco

@app.context_processor
def common():
    return {"user": session, "now": datetime.now().strftime("%Y-%m-%d")}

@app.route("/")
def home():
    return redirect(url_for("dashboard") if session.get("uid") else url_for("login"))

@app.route("/register", methods=["GET","POST"])
def register():
    if request.method == "POST":
        role = request.form["role"]
        if role not in ("student","examiner"): abort(400)
        con=db()
        try:
            con.execute("INSERT INTO users(name,email,password,role,department,status) VALUES(?,?,?,?,?,?)",
                (request.form["name"],request.form["email"].lower(),generate_password_hash(request.form["password"]),
                 role,request.form.get("department",""),"pending" if role=="examiner" else "approved"))
            con.commit()
            flash("Registration successful. Examiner accounts require Admin approval." if role=="examiner" else "Registration successful. Please log in.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("Email already registered.")
        finally: con.close()
    return render_template("register.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method=="POST":
        con=db(); u=con.execute("SELECT * FROM users WHERE email=?",(request.form["email"].lower(),)).fetchone(); con.close()
        if u and check_password_hash(u["password"],request.form["password"]):
            if u["status"]!="approved":
                flash("Your examiner account is awaiting Admin approval."); return redirect(url_for("login"))
            session.update(uid=u["id"],name=u["name"],role=u["role"])
            return redirect(url_for("dashboard"))
        flash("Invalid email or password.")
    return render_template("login.html")

@app.route("/logout")
def logout():
    session.clear(); return redirect(url_for("login"))

@app.route("/dashboard")
@login_required
def dashboard():
    con=db(); role=session["role"]
    if role=="admin":
        stats={t:con.execute(q).fetchone()[0] for t,q in {
          "Courses":"SELECT COUNT(*) FROM courses","Examinations":"SELECT COUNT(*) FROM exams",
          "Examiners":"SELECT COUNT(*) FROM users WHERE role='examiner'","Students":"SELECT COUNT(*) FROM users WHERE role='student'",
          "Slots":"SELECT COUNT(*) FROM slots","Bookings":"SELECT COUNT(*) FROM bookings WHERE status='Booked'"}.items()}
        pending=con.execute("SELECT * FROM users WHERE role='examiner' AND status='pending'").fetchall()
        con.close(); return render_template("admin.html",stats=stats,pending=pending)
    if role=="examiner":
        exams=con.execute("""SELECT DISTINCT e.* FROM exams e JOIN slots s ON s.exam_id=e.id
                             WHERE s.examiner_id=?""",(session["uid"],)).fetchall()
        slots=con.execute("SELECT * FROM slots WHERE examiner_id=? ORDER BY date,start_time",(session["uid"],)).fetchall()
        pending=con.execute("""SELECT COUNT(*) FROM bookings b JOIN slots s ON b.slot_id=s.id
                               LEFT JOIN evaluations v ON v.booking_id=b.id
                               WHERE s.examiner_id=? AND b.status='Booked' AND v.id IS NULL""",(session["uid"],)).fetchone()[0]
        con.close(); return render_template("examiner.html",exams=exams,slots=slots,pending=pending)
    exams=con.execute("""SELECT e.*,c.name course FROM exams e JOIN courses c ON c.id=e.course_id
                         WHERE e.status IN ('Booking Open','Closed','Completed') ORDER BY e.id DESC""").fetchall()
    bookings=con.execute("""SELECT b.*,e.name exam,s.date,s.start_time,s.end_time,v.marks,v.remarks,v.published
      FROM bookings b JOIN slots s ON b.slot_id=s.id JOIN exams e ON e.id=s.exam_id
      LEFT JOIN evaluations v ON v.booking_id=b.id WHERE b.student_id=? ORDER BY s.date""",(session["uid"],)).fetchall()
    available_slots=con.execute("""SELECT s.*,e.id exam_id,u.name examiner,
      s.capacity-(SELECT COUNT(*) FROM bookings b WHERE b.slot_id=s.id AND b.status='Booked') remaining
      FROM slots s JOIN exams e ON e.id=s.exam_id JOIN users u ON u.id=s.examiner_id
      WHERE e.status='Booking Open' AND s.status='Available' ORDER BY s.date,s.start_time""").fetchall()
    con.close(); return render_template("student.html",exams=exams,bookings=bookings,available_slots=available_slots)

@app.route("/admin/course", methods=["GET","POST"])
@roles("admin")
def courses():
    con=db()
    if request.method=="POST":
        try:
            con.execute("INSERT INTO courses(code,name,description) VALUES(?,?,?)",
                        (request.form["code"],request.form["name"],request.form["description"]))
            con.commit(); flash("Course created.")
        except sqlite3.IntegrityError: flash("Course code already exists.")
    rows=con.execute("SELECT * FROM courses ORDER BY id DESC").fetchall(); con.close()
    return render_template("courses.html",rows=rows)

@app.route("/admin/course/delete/<int:id>", methods=["POST"])
@roles("admin")
def delete_course(id):
    con=db()
    try: con.execute("DELETE FROM courses WHERE id=?",(id,)); con.commit(); flash("Course deleted.")
    except sqlite3.IntegrityError: flash("Cannot delete a course linked to an examination.")
    con.close(); return redirect(url_for("courses"))

@app.route("/admin/exam", methods=["GET","POST"])
@roles("admin")
def exams():
    con=db()
    if request.method=="POST":
        con.execute("""INSERT INTO exams(course_id,name,exam_type,duration,max_marks,booking_start,booking_end,status)
          VALUES(?,?,?,?,?,?,?,'Draft')""",(request.form["course_id"],request.form["name"],request.form["exam_type"],
          request.form["duration"],request.form["max_marks"],request.form["booking_start"],request.form["booking_end"]))
        con.commit(); flash("Examination created.")
    rows=con.execute("SELECT e.*,c.name course FROM exams e JOIN courses c ON c.id=e.course_id ORDER BY e.id DESC").fetchall()
    cs=con.execute("SELECT * FROM courses WHERE status='Active'").fetchall(); con.close()
    return render_template("exams.html",rows=rows,courses=cs)

@app.route("/admin/exam/status/<int:id>", methods=["POST"])
@roles("admin")
def exam_status(id):
    status=request.form["status"]
    if status not in ("Draft","Slot Creation","Booking Open","Closed","Completed"): abort(400)
    con=db(); con.execute("UPDATE exams SET status=? WHERE id=?",(status,id)); con.commit(); con.close()
    flash("Examination status updated."); return redirect(url_for("exams"))

@app.route("/admin/rubric", methods=["GET","POST"])
@roles("admin")
def rubric():
    con=db()
    if request.method=="POST":
        con.execute("INSERT INTO rubrics(exam_id,criterion,max_marks,weightage,description) VALUES(?,?,?,?,?)",
          (request.form["exam_id"],request.form["criterion"],request.form["max_marks"],request.form["weightage"],request.form["description"]))
        con.commit(); flash("Rubric criterion added.")
    rows=con.execute("SELECT r.*,e.name exam FROM rubrics r JOIN exams e ON e.id=r.exam_id ORDER BY r.id DESC").fetchall()
    es=con.execute("SELECT * FROM exams").fetchall(); con.close()
    return render_template("rubrics.html",rows=rows,exams=es)

@app.route("/admin/approve/<int:id>", methods=["POST"])
@roles("admin")
def approve(id):
    con=db(); con.execute("UPDATE users SET status='approved' WHERE id=? AND role='examiner'",(id,)); con.commit(); con.close()
    flash("Examiner approved."); return redirect(url_for("dashboard"))

@app.route("/admin/users")
@roles("admin")
def users():
    con=db(); rows=con.execute("SELECT id,name,email,role,department,status FROM users ORDER BY role,name").fetchall(); con.close()
    return render_template("users.html",rows=rows)

@app.route("/examiner/slots", methods=["GET","POST"])
@roles("examiner")
def slots():
    con=db()
    if request.method=="POST":
        exam=con.execute("SELECT * FROM exams WHERE id=?",(request.form["exam_id"],)).fetchone()
        if not exam or exam["status"]!="Slot Creation":
            flash("Admin has not opened slot creation for this examination.")
        else:
            con.execute("""INSERT INTO slots(exam_id,examiner_id,date,start_time,end_time,capacity)
              VALUES(?,?,?,?,?,?)""",(exam["id"],session["uid"],request.form["date"],request.form["start_time"],
              request.form["end_time"],request.form["capacity"]))
            con.commit(); flash("Slot created.")
    es=con.execute("SELECT * FROM exams WHERE status='Slot Creation'").fetchall()
    own=con.execute("SELECT * FROM slots WHERE examiner_id=? ORDER BY date",(session["uid"],)).fetchall()
    con.close(); return render_template("slots.html",exams=es,rows=own)

@app.route("/examiner/slot/delete/<int:id>",methods=["POST"])
@roles("examiner")
def delete_slot(id):
    con=db(); s=con.execute("SELECT * FROM slots WHERE id=? AND examiner_id=?",(id,session["uid"])).fetchone()
    if s and con.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=?",(id,)).fetchone()[0]==0:
        con.execute("DELETE FROM slots WHERE id=?",(id,)); con.commit(); flash("Slot removed.")
    else: flash("Slot cannot be removed after bookings exist.")
    con.close(); return redirect(url_for("slots"))

@app.route("/student/book/<int:id>",methods=["POST"])
@roles("student")
def book(id):
    con=db(); s=con.execute("""SELECT s.*,e.status exam_status,e.booking_start,e.booking_end FROM slots s
       JOIN exams e ON e.id=s.exam_id WHERE s.id=?""",(id,)).fetchone()
    today=datetime.now().strftime("%Y-%m-%d")
    if not s or s["exam_status"]!="Booking Open" or (s["booking_start"] and today<s["booking_start"]) or (s["booking_end"] and today>s["booking_end"]):
        flash("Booking is not currently open for this slot.")
    else:
        count=con.execute("SELECT COUNT(*) FROM bookings WHERE slot_id=? AND status='Booked'",(id,)).fetchone()[0]
        duplicate=con.execute("""SELECT COUNT(*) FROM bookings b JOIN slots x ON b.slot_id=x.id
             WHERE b.student_id=? AND x.exam_id=? AND b.status='Booked'""",(session["uid"],s["exam_id"])).fetchone()[0]
        if count>=s["capacity"]: flash("This slot is full.")
        elif duplicate: flash("You already have a booking for this examination.")
        else:
            con.execute("INSERT INTO bookings(student_id,slot_id) VALUES(?,?)",(session["uid"],id)); con.commit(); flash("Slot booked successfully.")
    con.close(); return redirect(url_for("dashboard"))

@app.route("/student/cancel/<int:id>",methods=["POST"])
@roles("student")
def cancel(id):
    con=db(); b=con.execute("""SELECT b.id,e.booking_end FROM bookings b JOIN slots s ON b.slot_id=s.id
      JOIN exams e ON e.id=s.exam_id WHERE b.id=? AND b.student_id=? AND b.status='Booked'""",(id,session["uid"])).fetchone()
    today=datetime.now().strftime("%Y-%m-%d")
    if b and (not b["booking_end"] or today<=b["booking_end"]):
        con.execute("UPDATE bookings SET status='Cancelled' WHERE id=?",(id,)); con.commit(); flash("Booking cancelled.")
    else: flash("Booking cannot be cancelled now.")
    con.close(); return redirect(url_for("dashboard"))

@app.route("/examiner/evaluate")
@roles("examiner")
def evaluate_list():
    con=db(); rows=con.execute("""SELECT b.id booking_id,u.name student,e.name exam,s.date,v.id evaluated
      FROM bookings b JOIN slots s ON b.slot_id=s.id JOIN exams e ON s.exam_id=e.id
      JOIN users u ON u.id=b.student_id LEFT JOIN evaluations v ON v.booking_id=b.id
      WHERE s.examiner_id=? AND b.status='Booked' ORDER BY s.date""",(session["uid"],)).fetchall()
    con.close(); return render_template("evaluate.html",rows=rows)

@app.route("/examiner/evaluate/<int:id>",methods=["GET","POST"])
@roles("examiner")
def evaluate(id):
    con=db()
    row=con.execute("""SELECT b.id,u.name student,e.name exam,e.max_marks FROM bookings b
      JOIN slots s ON b.slot_id=s.id JOIN exams e ON s.exam_id=e.id JOIN users u ON u.id=b.student_id
      WHERE b.id=? AND s.examiner_id=? AND b.status='Booked'""",(id,session["uid"])).fetchone()
    if not row: con.close(); abort(404)
    if request.method=="POST":
        marks=float(request.form["marks"])
        if marks<0 or marks>row["max_marks"]:
            flash("Marks must be between 0 and maximum marks.")
        else:
            con.execute("""INSERT INTO evaluations(booking_id,marks,remarks,published) VALUES(?,?,?,?)
              ON CONFLICT(booking_id) DO UPDATE SET marks=excluded.marks,remarks=excluded.remarks,published=excluded.published""",
              (id,marks,request.form["remarks"],1 if request.form.get("published") else 0))
            con.commit(); flash("Evaluation saved."); con.close(); return redirect(url_for("evaluate_list"))
    con.close(); return render_template("evaluate_form.html",row=row)

@app.route("/admin/bookings")
@roles("admin")
def all_bookings():
    con=db(); rows=con.execute("""SELECT b.id,b.status,u.name student,e.name exam,s.date,s.start_time,x.name examiner
      FROM bookings b JOIN users u ON u.id=b.student_id JOIN slots s ON s.id=b.slot_id
      JOIN exams e ON e.id=s.exam_id JOIN users x ON x.id=s.examiner_id ORDER BY s.date""").fetchall()
    con.close(); return render_template("bookings.html",rows=rows)

@app.errorhandler(403)
def forbidden(e): return render_template("message.html",message="Access denied for your role."),403
@app.errorhandler(404)
def notfound(e): return render_template("message.html",message="The requested record was not found."),404

if __name__=="__main__":
    init_db()
    app.run(debug=True)
