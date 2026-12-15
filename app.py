import hashlib
import secrets
import json
import random
import shutil
import sqlite3
import threading
import time
import uuid
from flask import Flask, render_template, make_response, jsonify, request, redirect, url_for, abort, send_from_directory, session
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from flask_bcrypt import Bcrypt
import os
import argparse
from urllib.parse import parse_qs
from contextlib import contextmanager
from werkzeug.middleware.proxy_fix import ProxyFix
from datetime import datetime, timedelta
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.sql import func

parser = argparse.ArgumentParser()
parser.add_argument('--port', type=int, default=5000)
parser.add_argument('--debug', action='store_true')

args, _ = parser.parse_known_args()

def GetOrCreateSecret():
	os.makedirs("data/persist", exist_ok=True)
	secret = "data/persist/secret.txt"
	if not os.path.exists(secret):
		with open(secret, "w") as f:
			f.write(str(secrets.token_hex(32)))
	return open(secret, "r").read()

app = Flask(__name__)
app.secret_key = GetOrCreateSecret()

PROXY_COUNT = int(os.environ.get("CW_PROXY_COUNT", "1"))
if PROXY_COUNT > 0:
	app.wsgi_app = ProxyFix(app.wsgi_app, x_for=PROXY_COUNT, x_proto=PROXY_COUNT)
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024 # 2MB
app.config['SESSION_COOKIE_SECURE'] = os.environ.get("CW_INSECURE_COOKIES") != "1"
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = "Lax"

bcrypt = Bcrypt(app)

login_manager = LoginManager(app)
login_manager.login_view = '/'


class Base(DeclarativeBase):
  pass
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///cardwars.db"
db = SQLAlchemy(model_class=Base)
db.init_app(app)

#Lets the WebGL build, served from another origin, call the game API. Admin pages are left out.
#Set CW_CORS_ORIGINS to a comma-separated list (e.g. "https://play.example.com") to allow only those origins.
CORS_ORIGINS = os.environ.get("CW_CORS_ORIGINS", "*")

@app.after_request
def AddCorsHeaders(response):
	origin = request.headers.get("Origin")
	if origin is None or request.path.startswith("/admin"):
		return response
	if CORS_ORIGINS.strip() == "*":
		response.headers["Access-Control-Allow-Origin"] = "*"
	elif origin in [o.strip() for o in CORS_ORIGINS.split(",")]:
		response.headers["Access-Control-Allow-Origin"] = origin
		response.vary.add("Origin")
	else:
		return response
	response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, If-Match, If-None-Match, X-UDID, x-nick-description"
	response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
	response.headers["Access-Control-Expose-Headers"] = "ETag, Date, WWW-Authenticate"
	response.headers["Access-Control-Max-Age"] = "86400"
	return response

badcharaters = ['/','\\', ':', '*', '?', '"', '<', '>', '|', ";", "%", "^", "&", "(", ")", "{", "}", "[", "]"]

@app.route("/persist/version.txt")
def PersistVersion():
	with open("data/persist/version.txt", "r") as f:
		return f.read()

class Admin(UserMixin, db.Model):
	username: Mapped[str] = mapped_column(db.String(80), primary_key=True, unique=True, nullable=False)
	password: Mapped[str] = mapped_column(db.String(80), nullable=False)
 
	def get_id(self):
		return str(self.username)
 
@login_manager.user_loader
def load_user(user_id):
    return Admin.query.get(user_id)
 
def CsrfToken():
	if "csrf" not in session:
		session["csrf"] = secrets.token_hex(32)
	return session["csrf"]
app.jinja_env.globals["csrf_token"] = CsrfToken

@app.before_request
def CheckAdminCsrf():
	if request.method == "POST" and request.path.startswith("/admin"):
		sent = request.form.get("csrf_token", "")
		if "csrf" not in session or not secrets.compare_digest(sent, session["csrf"]):
			abort(400, "Invalid or missing CSRF token. Reload the page and try again.")

LOGIN_MAX_FAILURES = 5
LOGIN_WINDOW = timedelta(minutes=15)
login_failures = {}
login_failures_lock = threading.Lock()

def LoginBlocked(ip):
	cutoff = datetime.now() - LOGIN_WINDOW
	with login_failures_lock:
		attempts = [t for t in login_failures.get(ip, []) if t > cutoff]
		if attempts:
			login_failures[ip] = attempts
		else:
			login_failures.pop(ip, None)
		return len(attempts) >= LOGIN_MAX_FAILURES

def RecordLoginFailure(ip):
	with login_failures_lock:
		login_failures.setdefault(ip, []).append(datetime.now())
	Log("admin", f"Failed login from {ip}")

@app.route("/admin", methods=['GET', 'POST'])
def AdminPage():
	if request.method == 'GET':
		if current_user.is_authenticated:
			messages = Message.query.order_by(Message.id.desc()).all()
			received_counts = dict(db.session.query(MessageReceipt.message_id, func.count()).group_by(MessageReceipt.message_id).all())
			return render_template('admin.html', matches=MatchData.query.order_by(MatchData.expiration_date).all(), version=PersistVersion(), tournament=GetTorunamentData(), messages=messages, received_counts=received_counts)
		else:
			return render_template('login.html')
	if request.method == 'POST':
		ip = request.remote_addr
		if LoginBlocked(ip):
			return make_response("Too many failed logins. Try again later.", 429)
		username = request.form.get('username', '')
		password = request.form.get('password', '')
		db_user = Admin.query.filter_by(username=username).first()
		if db_user is None or not bcrypt.check_password_hash(db_user.password, password):
			RecordLoginFailure(ip)
			return make_response("Invalid Username or Password!", 400)
		session.clear()
		login_user(db_user)
		return redirect("/admin")

@app.route("/admin/messages", methods=['POST'])
@login_required
def AdminCreateMessage():
	text = request.form.get("text", "").strip()
	if not text:
		return make_response("Message text is required!", 400)
	try:
		gems = max(0, int(request.form.get("gems") or 0))
		coins = max(0, int(request.form.get("coins") or 0))
	except ValueError:
		return make_response("Gems and coins must be whole numbers!", 400)
	message = Message(text=text, gems=gems, coins=coins)
	db.session.add(message)
	db.session.commit()
	Log("admin", f"Created message {message.id} ({gems} gems, {coins} coins)")
	return redirect("/admin")

@app.route("/admin/messages/<int:message_id>/delete", methods=['POST'])
@login_required
def AdminDeleteMessage(message_id):
	message = db.session.get(Message, message_id)
	if message is not None:
		MessageReceipt.query.filter_by(message_id=message_id).delete()
		db.session.delete(message)
		db.session.commit()
		Log("admin", f"Deleted message {message_id}")
	return redirect("/admin")

@app.route("/admin/logout")
def AdminLogout():
	logout_user()
	return redirect("/")

@app.route("/admin/backup", methods=['POST'])
@login_required
def AdminBackup():
    #get date and time
	now = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
	os.makedirs("backup/" + now, exist_ok=True)

	src = sqlite3.connect(os.path.join(app.instance_path, "cardwars.db"))
	dst = sqlite3.connect(f"backup/{now}/cardwars.db")
	try:
		src.backup(dst)
	finally:
		dst.close()
		src.close()
 
	#copy persist folder
	shutil.copytree("data/persist", f"backup/{now}/persist")
 
	#zip
	shutil.make_archive("backup/" + now, 'zip', "backup/" + now)
 
	#delete folder
	shutil.rmtree("backup/" + now)
	
	Log("admin", "Backed up")
	
	return make_response("OK", 200)

class Player(db.Model):
	username = db.Column(db.String(80), primary_key=True, unique=True, nullable=False)
	game = db.Column(db.String(8192), nullable=True)
	icon = db.Column(db.String(128), nullable=False)
	deck = db.Column(db.String(1024), nullable=True)
	deck_rank = db.Column(db.String(16), nullable=False)
	landscapes = db.Column(db.String(1024), nullable=False)
	leader = db.Column(db.String(128), nullable=False)
	leader_level = db.Column(db.String(16), nullable=False)
	level = db.Column(db.String(16), nullable=False)
	trophies = db.Column(db.String(16), nullable=False)
	streak = db.Column(db.String(16), nullable=False)
	wins = db.Column(db.String(16), nullable=False)
	losses = db.Column(db.String(16), nullable=False)
	tournament_trophies = db.Column(db.String(16), nullable=False, default="0")
	tournament_wins = db.Column(db.String(16), nullable=False, default="0")
	tournament_losses = db.Column(db.String(16), nullable=False, default="0")
	tournament_outcome = db.Column(db.String(1024), nullable=False, default="[]")
	token_hash = db.Column(db.String(64), nullable=True, index=True)
	display_name = db.Column(db.String(32), nullable=True)

	def shown_name(self):
		return self.display_name or self.username

	def as_dict(self):
		return {c.name: getattr(self, c.name) for c in self.__table__.columns}

class AuthToken(db.Model):
	token_hash = db.Column(db.String(64), primary_key=True)
	username = db.Column(db.String(80), nullable=False, index=True)
	created = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

#Version of each player's cloud save
class SaveVersion(db.Model):
	username = db.Column(db.String(80), primary_key=True)
	rev = db.Column(db.Integer, nullable=False, default=0)
	device_hash = db.Column(db.String(32), nullable=False, default="")

	def etag(self):
		#The game splits this on '-' and compares the second part with md5(its device id)
		return f"{self.rev}-{self.device_hash}"

#code for signing in to an existing account on another device
class TransferCode(db.Model):
	code_hash = db.Column(db.String(64), primary_key=True)
	username = db.Column(db.String(80), nullable=False, unique=True)
	expires = db.Column(db.DateTime, nullable=False)

@app.route("/")
def Index():
    return "200 App server running"

@app.route("/account/preAuth/")
def AccountPreAuth():
	data ={}
	return jsonify(data)

def EncryptPassword(password):
	return bcrypt.generate_password_hash(password).decode('utf-8')

def HashToken(token):
	return hashlib.sha256(token.encode('utf-8')).hexdigest()

def IssueToken(player):
	token = secrets.token_urlsafe(32)
	db.session.add(AuthToken(token_hash=HashToken(token), username=player.username))
	db.session.commit()
	return token

def CurrentPlayer():
	"""Player for the request's 'Authorization: Bearer <token>' header, or aborts with 401."""
	header = request.headers.get("Authorization", "")
	if not header.startswith("Bearer "):
		abort(401)
	token = header[len("Bearer "):].strip()
	if not token:
		abort(401)
	token_hash = HashToken(token)
	row = db.session.get(AuthToken, token_hash)
	if row is not None:
		player = db.session.get(Player, row.username)
	else:
		player = Player.query.filter_by(token_hash=token_hash).first()
	if player is None:
		abort(401)
	return player

def NewPlayer(username):
	return Player(
		username = username,
		game = None,
		icon = "CharacterIconAtlas",
		deck = None,
		deck_rank = "10",
		landscapes = "{\"landscape\":[\"Corn\",\"Corn\",\"Corn\",\"Swamp\"],}",
		leader = "Leader_Jake",
		leader_level = "1",
		level = "1",
		trophies = "0",
		streak = "0",
		wins = "0",
		losses = "0",
		tournament_trophies = "0",
		tournament_wins = "0",
		tournament_losses = "0",
		tournament_outcome = "[]"
	)

#Creates an anonymous account. The client keeps the token and sends it on every request.
@app.route("/account/guest", methods=['POST'])
def AccountGuest():
	for _ in range(20):
		username = f"Player{secrets.randbelow(10**8):08d}"
		if Player.query.filter_by(username=username).first() is None:
			break
	else:
		return make_response("Could not allocate a username", 503)

	player = NewPlayer(username)
	db.session.add(player)
	db.session.commit()
	token = IssueToken(player)

	Log("player", "Created guest account: " + username)
	return jsonify({"success": True, "username": username, "token": token})

#Checks a stored token is still valid
@app.route("/account/me", methods=['GET'])
def AccountMe():
	player = CurrentPlayer()
	return jsonify({"success": True, "username": player.username})

TRANSFER_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" #no 0/O or 1/I
TRANSFER_CODE_MINUTES = 15

def NormalizeTransferCode(code):
	return "".join(c for c in code.upper() if c in TRANSFER_CODE_ALPHABET)

#Old device: get a code to type into the new device
@app.route("/account/transfer_code", methods=['POST'])
def AccountTransferCode():
	player = CurrentPlayer()
	code = "".join(secrets.choice(TRANSFER_CODE_ALPHABET) for _ in range(8))
	TransferCode.query.filter_by(username=player.username).delete()
	expires = datetime.utcnow() + timedelta(minutes=TRANSFER_CODE_MINUTES)
	db.session.add(TransferCode(code_hash=HashToken(code), username=player.username, expires=expires))
	db.session.commit()
	return jsonify({"success": True, "code": f"{code[:4]}-{code[4:]}", "expires_in": TRANSFER_CODE_MINUTES * 60})

#New device: swap the code for a token on that account. Each code works once.
@app.route("/account/redeem", methods=['POST'])
def AccountRedeem():
	code = NormalizeTransferCode(request.form.get("code", ""))
	row = db.session.get(TransferCode, HashToken(code)) if len(code) == 8 else None
	if row is None or row.expires < datetime.utcnow():
		if row is not None:
			db.session.delete(row)
			db.session.commit()
		Log("player", f"Bad transfer code from {request.remote_addr}")
		return jsonify({"success": False, "message": "That code is wrong or has expired."})
	player = db.session.get(Player, row.username)
	db.session.delete(row)
	db.session.commit()
	token = IssueToken(player)
	Log("player", "Transferred account to a new device: " + player.username)
	return jsonify({"success": True, "username": player.username, "token": token})

def InvalidUsername(username):
	username = username.lower()
	for char in badcharaters:
		if char in username:
			return True
	if username == 'ua' or username == 'guest':
		return True
	return False

@app.route("/persist/<username>/game", methods=['GET', 'PUT'])
def PersistGame(username):
	db_user = CurrentPlayer()
	if db_user.username != username:
		abort(403)
	
	version = db.session.get(SaveVersion, db_user.username)
	if version is None:
		version = SaveVersion(username=db_user.username, rev=0, device_hash="")

	if request.method == 'GET':
		if db_user.game is None:
			return make_response("No game found!", 404)
		if request.headers.get("If-None-Match") == version.etag():
			response = make_response("", 304)
		else:
			response = make_response(db_user.game, 200)
		response.headers["ETag"] = version.etag()
		return response

	if request.method == 'PUT':
		udid = request.headers.get("X-UDID", "")
		device_hash = hashlib.md5(udid.encode('utf-8')).hexdigest() if udid else ""
		if_match = request.headers.get("If-Match")
		if db_user.game is not None and if_match is not None and if_match != version.etag() and device_hash != version.device_hash:
			return make_response("Save changed on another device", 412)

		db_user.game = request.data
		version.rev += 1
		version.device_hash = device_hash
		db.session.merge(version)
		db.session.commit()
		response = make_response("OK", 200)
		response.headers["ETag"] = version.etag()
		return response

class Message(db.Model):
	id = db.Column(db.Integer, primary_key=True, autoincrement=True)
	text = db.Column(db.String(1024), nullable=False)
	gems = db.Column(db.Integer, nullable=False, default=0)
	coins = db.Column(db.Integer, nullable=False, default=0)
	created = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

class MessageReceipt(db.Model):
	username = db.Column(db.String(80), primary_key=True)
	message_id = db.Column(db.Integer, primary_key=True)

@app.route("/persist/messages_received_ids")
def PersistMessagesReceivedIDs():
	player = CurrentPlayer()
	received = db.session.query(MessageReceipt.message_id).filter_by(username=player.username)
	messages = Message.query.filter(Message.id.notin_(received)).order_by(Message.id).all()
	return jsonify([str(m.id) for m in messages])

@app.route("/persist/messages_get/<string:message>")
def PersistMessagesGet(message):
	player = CurrentPlayer()
	db_message = db.session.get(Message, int(message)) if message.isdigit() else None
	if db_message is None:
		return jsonify({"message": "Message not found!"})
	if db.session.get(MessageReceipt, (player.username, db_message.id)) is None:
		db.session.add(MessageReceipt(username=player.username, message_id=db_message.id))
		db.session.commit()
	return jsonify({"message": db_message.text, "hard_currency": db_message.gems, "soft_currency": db_message.coins})

def MultiplayerInfo(db_user):
	return {
		"name": db_user.shown_name(),
		"icon": db_user.icon,
		"leader": db_user.leader,
		"level": db_user.level,
		"trophies": db_user.tournament_trophies
	}

#404 makes the game show its "enter your name" prompt, which then posts to new_player
@app.route("/multiplayer/player/<string:username>")
def MultiplayerPlayer(username):
	db_user = Player.query.filter_by(username=username).first()
	if db_user is None or not db_user.display_name:
		return make_response(jsonify({"success": False}), 404)
	return jsonify(MultiplayerInfo(db_user))

DISPLAY_NAME_MAX = 20

def DisplayNameProblem(name, player):
	if len(name) < 3 or len(name) > DISPLAY_NAME_MAX:
		return "length"
	if InvalidUsername(name) or any(not c.isprintable() for c in name):
		return "characters"
	#Looks like someone else's account id
	if name.lower() != player.username.lower() and Player.query.filter(func.lower(Player.username) == name.lower()).first() is not None:
		return "taken"
	taken = Player.query.filter(func.lower(Player.display_name) == name.lower(), Player.username != player.username).first()
	if taken is not None:
		return "taken"
	return None

#Sets the player's display name (first time in multiplayer) and their multiplayer deck
@app.route("/multiplayer/new_player/", methods=['POST'])
def MultiplayerNewPlayer():
	data = parse_qs(request.get_data().decode('utf-8'))
	data = {k: v[0] if len(v) == 1 else v for k, v in data.items()}

	db_user = CurrentPlayer()
	name = " ".join(str(data.get("name", "")).split())
	problem = DisplayNameProblem(name, db_user)
	if problem is not None:
		Log("player", f"Rejected display name for {db_user.username} ({problem}): {name!r}")
		#403 makes the game show its bad name warning
		return make_response(jsonify({"success": False, "reason": problem}), 403)

	db_user.display_name = name
	for field in ("icon", "deck", "deck_rank", "landscapes", "leader", "leader_level", "level"):
		if field in data:
			setattr(db_user, field, str(data[field]))
	db.session.commit()

	Log("player", f"{db_user.username} set display name: {name}")
	return jsonify({"success": True, "data": MultiplayerInfo(db_user)})


@app.route("/multiplayer/update_deck/", methods=['POST'])
def MultiplayerUpdateDeck():
	data = parse_qs(request.get_data().decode('utf-8'))
	data = {k: v[0] if len(v) == 1 else v for k, v in data.items()}
 
	db_user = CurrentPlayer()
	db_user.deck = data["deck"]
	db_user.deck_rank = data["deck_rank"]
	db_user.landscapes = data["landscapes"]
	db_user.leader = data["leader"]
	db_user.leader_level = data["leader_level"]
	db.session.commit()

	return make_response("OK", 200)

@app.route("/multiplayer/update_player/", methods=['POST'])
def MultiplayerUpdatePlayer():
	data = parse_qs(request.get_data().decode('utf-8'))
	data = {k: v[0] if len(v) == 1 else v for k, v in data.items()}
 
	db_user = CurrentPlayer()
	db_user.icon = data["icon"]
	db_user.level = data["level"]
	db.session.commit()

	return make_response("OK", 200)

class MatchData(db.Model):
	match_id = db.Column(db.String(255), primary_key=True)
	name = db.Column(db.String(255))
	icon = db.Column(db.String(255))
	deck = db.Column(db.String(255))
	landscapes = db.Column(db.String(255))
	leader = db.Column(db.String(255))
	leader_level = db.Column(db.String(255))
	wager_win = db.Column(db.String(255))
	wager_lose = db.Column(db.String(255))
	streak = db.Column(db.String(255))
	streak_bonus = db.Column(db.String(255))
	deck_rank = db.Column(db.String(255))
	expiration_date = db.Column(db.String(255))
	owner = db.Column(db.String(80), nullable=True)

	def as_dict(self):
		return {c.name: getattr(self, c.name) for c in self.__table__.columns}

@app.route("/multiplayer/matchmake/find/", methods=['POST'])
def MultiplayerMatchmakeFind():
	if request.method == 'POST':
		data = parse_qs(request.get_data().decode('utf-8'))
		data = {k: v[0] if len(v) == 1 else v for k, v in data.items()}
  
		data["name"] = CurrentPlayer().username

		PlayerLevel = int(data["level"])
  
		Candidates = []
  

		db_users = Player.query.all()
		for otherdata in db_users:
			if otherdata.username != data["name"]:
				#Check if player is within a certain level range
				if abs(int(otherdata.level) - int(PlayerLevel)) <= 30:
					#Check if player has a valid deck
					if otherdata.deck != "" and otherdata.deck != None:
						Candidates.append(otherdata)

		if len(Candidates) > 0:
			#we found a match
			#choose a random player
			Opponent = random.choice(Candidates)
			return CreateMatch(data["name"], Opponent)
		Log("matchmaking", f"Couldn't find a match for {data['name']}, Level: {PlayerLevel}!")
		#we couldnt find a match
		return make_response("Couldn't find a match!", 404)
		
MATCH_MINUTES = 30 #how long a found match stays open
MIN_MATCH_SECONDS = 60 #no real game ends faster than this
MAX_TROPHY_MATCHES_PER_HOUR = 20

#One row per match that paid out trophies, for the hourly limit
class TrophyAward(db.Model):
	id = db.Column(db.Integer, primary_key=True, autoincrement=True)
	username = db.Column(db.String(80), nullable=False, index=True)
	awarded = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

#Why this match shouldn't pay out trophies, or None if it should
def TrophyLimitReason(db_user, match):
	expires = datetime.strptime(match.expiration_date, "%Y-%m-%dT%H:%M:%S")
	started = expires - timedelta(minutes=MATCH_MINUTES)
	now = datetime.now()
	if now > expires:
		return "match expired"
	if now < started + timedelta(seconds=MIN_MATCH_SECONDS):
		return "match finished too fast"
	hour_ago = datetime.utcnow() - timedelta(hours=1)
	TrophyAward.query.filter(TrophyAward.username == db_user.username, TrophyAward.awarded < hour_ago).delete()
	if TrophyAward.query.filter(TrophyAward.username == db_user.username).count() >= MAX_TROPHY_MATCHES_PER_HOUR:
		return "hourly limit reached"
	return None

def CreateMatch(Player1, Player2):
	#get timestamp
	#example:2023-11-30T15:30:00

	expdate = (datetime.now()+timedelta(minutes=MATCH_MINUTES)).strftime("%Y-%m-%dT%H:%M:%S")
 
	#get player streak
	player1data = Player.query.filter_by(username=Player1).first()

	MatchData.query.filter_by(owner=Player1).delete()

	match_id = f"{Player1}-{Player2.username}-{uuid.uuid4()}"
 
	match = MatchData(
		match_id=match_id,
		owner=Player1,
		name=Player2.shown_name(),
		icon=Player2.icon,
		deck=Player2.deck,
		landscapes=Player2.landscapes,
		leader=Player2.leader,
		leader_level=Player2.leader_level,
		wager_win=f"{random.randint(4, 10)}",
		wager_lose="1",
		streak=str(int(player1data.streak)),
		streak_bonus=str(min(int(player1data.streak), 4)),
		deck_rank=Player2.deck_rank,
		expiration_date=expdate
	)
 
	db.session.add(match)
	db.session.commit()
 
	print(f"Match Created: {match_id}") 
	
	return jsonify(match.as_dict())
  
@app.route("/multiplayer/matchmake/start/", methods=['POST'])
def MultiplayerMatchmakeStart():
	if request.method == 'POST':
		data = parse_qs(request.get_data().decode('utf-8'))
		data = {k: v[0] if len(v) == 1 else v for k, v in data.items()}

		data["name"] = CurrentPlayer().username

		# find match
		match = MatchData.query.filter_by(match_id=data["match_id"], owner=data["name"]).first()

		if match:
			return match.deck
		else:
			#we couldnt find a match
			Log("matchmaking", f"Couldn't start a match for {data['name']}!")
			return make_response("Couldnt find a match!", 404)

@app.route("/multiplayer/matchmake/complete/", methods=['POST'])
def MultiplayerMatchmakeComplete():
	if request.method == 'POST':
		data = parse_qs(request.get_data().decode('utf-8'))
		data = {k: v[0] if len(v) == 1 else v for k, v in data.items()}
  
		db_user = CurrentPlayer()
		data["name"] = db_user.username

		match = MatchData.query.filter_by(match_id=data.get("match_id"), owner=db_user.username).first()
		if match and MatchData.query.filter_by(match_id=match.match_id).delete() == 1:
			limited = TrophyLimitReason(db_user, match)
			if limited is not None:
				db.session.commit()
				Log("matchmaking", f"No trophies for {db_user.username} ({limited})")
				return jsonify({"data": {"trophies": str(db_user.tournament_trophies)}})
			db.session.add(TrophyAward(username=db_user.username))

			#add trophies
			if data.get("loss") == "True":
				#Player lost
				#add to wager lose to player trophies
				db_user.trophies = str(int(db_user.trophies) + int(match.wager_lose))
				#add to tournament trophies
				db_user.tournament_trophies = str(int(db_user.tournament_trophies) + int(match.wager_lose))
				#reset streak
				db_user.streak = "0"
	
				db_user.losses = str(int(db_user.losses) + 1)
				db_user.tournament_losses = str(int(db_user.tournament_losses) + 1)
			else:
				#Player won
				#add to wager win to player trophies
				db_user.trophies = str(int(db_user.trophies) + int(match.wager_win))
				#add to tournament trophies
				db_user.tournament_trophies = str(int(db_user.tournament_trophies) + int(match.wager_win))
				#increase streak
				db_user.streak = str(int(db_user.streak) + 1)
	
				db_user.wins = str(int(db_user.wins) + 1)
				db_user.tournament_wins = str(int(db_user.tournament_wins) + 1)
			db.session.commit()

			print(f"Match Completed: {data['match_id']}")

			response = {
				"data":{
					"trophies": str(db_user.tournament_trophies),
				}
			}
			return jsonify(response)
		else:
			#we couldn't find a match
			Log("matchmaking", f"Couldn't complete a match for {data['name']}!")
			return make_response("Couldn't complete a match!", 404)

def GetTorunamentData():
	with open("data/persist/tournament/active.json", "r") as f:
		data = json.load(f)
	return data

#Send prizes
@app.route("/multiplayer/tournament/player/", methods=['GET'])
def MultiplayerTournamentPlayer():
	db_user = CurrentPlayer()

	data = {
		"success": True,
		"data": json.loads(db_user.tournament_outcome)
	}

	return jsonify(data)

#Player claims prizes
@app.route("/multiplayer/tournament/complete/", methods=['POST'])
def MultiplayerTournamentComplete():
	db_user = CurrentPlayer()

	#Remove only the claimed tournament's outcome
	tournament_id = request.form.get("tournament_id", "")
	outcomes = json.loads(db_user.tournament_outcome)
	db_user.tournament_outcome = json.dumps([o for o in outcomes if str(o.get("tournament_id")) != tournament_id])
	db.session.commit()
	return jsonify({"success": True})

@app.route("/multiplayer/tournament/expiration/", methods=['GET'])
def MultiplayerTournamentExpiration():
	
	tournament = GetTorunamentData()
	
	data = {
		"success": True,
		"data": {
			"tournament_id": str(tournament["tournament_id"]),
			"time": str(tournament["end_date"]),
		}
	}

	return jsonify(data)



#Global Leaderboard
@app.route("/multiplayer/active_leaderboard/", methods=['GET'])
def MultiplayerActiveLeaderboard():
    
    #get all players with more than 1 win
	db_users = Player.query.all()
	userdata = []
 
	for user in db_users:
		if int(user.trophies) > 0:
			userdata.append({
				"rank": 0,
				"prev_rank": 0,
				"player_name": user.shown_name(),
				"icon": user.icon,
				"leader": user.leader,
				"leader_level": user.leader_level,
				"trophies": user.trophies,
				"wins": user.wins,
				"losses": user.losses
			})
   
	#sort by trophies
	userdata.sort(key=lambda x: int(x["trophies"]), reverse=True)
 
	#set rank
	for i in range(len(userdata)):
		userdata[i]["rank"] = str(i + 1)
		userdata[i]["prev_rank"] = str(i + 1) #Temporary
    
	data = {
		"success": True,
		"data": userdata
	}
	return jsonify(data)

#Tournament rank
@app.route("/multiplayer/active_leaderboard/rank/", methods=['GET'])
def MultiplayerActiveLeaderboardRank():
		
	db_users = Player.query.all()
	userdata = []
 
	for user in db_users:
		if int(user.tournament_trophies) > 0:
			userdata.append({
				"rank": 0,
				"player_name": user.shown_name(),
				"_username": user.username,
				"trophies": user.tournament_trophies,
			})
   
	#sort by trophies
	userdata.sort(key=lambda x: int(x["trophies"]), reverse=True)
 
	#set rank
	for i in range(len(userdata)):
		userdata[i]["rank"] = str(i + 1)
  
	#find user in userdata
	username = request.args.get('username')
		
	for i in range(len(userdata)):
		if userdata[i]["_username"] == username:
			data = {
				"success": True,
				"data": {
					"rank": i + 1
				}
			}
			return jsonify(data)
    
	return make_response("User not found!", 404)

#Global rank
@app.route("/multiplayer/active_leaderboard/globalrank/", methods=['GET'])
def MultiplayerActiveLeaderboardGlobalRank():
		
	db_users = Player.query.all()
	userdata = []
 
	for user in db_users:
		if int(user.trophies) > 0:
			userdata.append({
				"rank": 0,
				"player_name": user.shown_name(),
				"_username": user.username,
				"trophies": user.trophies,
			})
   
	#sort by trophies
	userdata.sort(key=lambda x: int(x["trophies"]), reverse=True)
 
	#set rank
	for i in range(len(userdata)):
		userdata[i]["rank"] = str(i + 1)
  
	#find user in userdata
	username = request.args.get('username')
		
	for i in range(len(userdata)):
		if userdata[i]["_username"] == username:
			data = {
				"success": True,
				"data": {
					"rank": i + 1
				}
			}
			return jsonify(data)
    
	return make_response("User not found!", 404)

#Tournament Leaderboard
@app.route("/multiplayer/active_leaderboard/<string:username>", methods=['GET'])
def MultiplayerActiveLeaderboardUser(username):
	#get all players with more than 0 trophies
	db_users = Player.query.all()
	userdata = []
 
	for user in db_users:
		if int(user.tournament_trophies) > 0:
			userdata.append({
				"rank": 0,
				"prev_rank": 0,
				"player_name": user.shown_name(),
				"icon": user.icon,
				"leader": user.leader,
				"leader_level": user.leader_level,
				"trophies": user.tournament_trophies,
				"wins": user.tournament_wins,
				"losses": user.tournament_losses
			})
   
	#sort by trophies
	userdata.sort(key=lambda x: int(x["trophies"]), reverse=True)
 
	#set rank
	for i in range(len(userdata)):
		userdata[i]["rank"] = str(i + 1)
		userdata[i]["prev_rank"] = str(i + 1) #Temporary
  
	#only get top 100
	userdata = userdata[:100]
    
	data = {
		"success": True,
		"data": userdata
	}
	return jsonify(data)

TOURNAMENT_LOCK = "data/persist/tournament/update.lock"

@contextmanager
def TournamentLock():
	f = open(TOURNAMENT_LOCK, "a+")
	try:
		try:
			if os.name == "nt":
				import msvcrt
				f.seek(0)
				msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
			else:
				import fcntl
				fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
		except OSError:
			yield False #another worker has it
			return
		try:
			yield True
		finally:
			if os.name == "nt":
				f.seek(0)
				msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
			else:
				fcntl.flock(f, fcntl.LOCK_UN)
	finally:
		f.close()

MATCH_CLEANUP_SECONDS = 60
_last_match_cleanup = 0

#Deletes matches that expired without being completed
def DeleteExpiredMatches():
	global _last_match_cleanup
	if time.time() - _last_match_cleanup < MATCH_CLEANUP_SECONDS:
		return
	_last_match_cleanup = time.time()
	with app.app_context():
		#expiration_date is "%Y-%m-%dT%H:%M:%S", which sorts the same as the time it holds
		now = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
		deleted = MatchData.query.filter(MatchData.expiration_date < now).delete()
		db.session.commit()
		if deleted:
			Log("matchmaking", f"Deleted {deleted} expired matches")

def scheduled_task():
	while True:
		try:
			with TournamentLock() as held:
				if held:
					Update()
					DeleteExpiredMatches()
		except Exception as e:
			#never let one bad tick kill the thread
			Log("tournament", f"Update failed: {e!r}")
		time.sleep(1)

_update_thread = None

def StartTournamentThread():
	global _update_thread
	if args.debug and __name__ == '__main__' and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
		return
	if _update_thread is not None and _update_thread.is_alive():
		return

	_update_thread = threading.Thread(target=scheduled_task, name="tournament-update", daemon=True)
	_update_thread.start()

def SaveTournamentData(tournament):
	path = "data/persist/tournament/active.json"
	tmp = path + ".tmp"
	with open(tmp, "w") as f:
		json.dump(tournament, f)
	for attempt in range(10):
		try:
			os.replace(tmp, path)
			return
		except PermissionError:
			#Windows: target briefly open by a reader
			time.sleep(0.1)
	os.replace(tmp, path)

def Update():
	with app.app_context():
		#Get tournament data
		tournament = GetTorunamentData()

		#Check if end date has passed
		enddate = datetime.strptime(tournament["end_date"], "%Y-%m-%dT%H:%M:%S").timestamp()
		if time.time() > enddate:
				TournamentEnd()
    
def TournamentEnd():
	
	#Get tournament data
	tournament = GetTorunamentData()
 
 
	#get all players
	db_users = Player.query.all()
	userdata = []

	#rank players
	for user in db_users:
		if int(user.tournament_trophies) > 0:
			userdata.append({
				"rank": 0,
				"player_name": user.username,
				"tournament_trophies": user.tournament_trophies
			})
   
	#sort by trophies
	userdata.sort(key=lambda x: int(x["tournament_trophies"]), reverse=True)
 
	#set rank
	for i in range(len(userdata)):
		userdata[i]["rank"] = str(i + 1)
  
	#Only keep top 100
	userdata = userdata[:100]
 
	#log players
	for i in range(len(userdata)):
		Log("tournament", f"Player {userdata[i]['player_name']} finished tournament {tournament['tournament_id']} with rank {userdata[i]['rank']}")
 
	#go through each player and add their outcome
	for i in range(len(userdata)):
		user = Player.query.filter_by(username=userdata[i]["player_name"]).first()
		useroutcome = {
			"tournament_id": str(tournament["tournament_id"]),
			"outcome": str(userdata[i]["rank"]),
		}
		playeroutcome = json.loads(user.tournament_outcome)
		playeroutcome.append(useroutcome)
		#append outcome to tournament_outcome
		user.tournament_outcome = json.dumps(playeroutcome)

	#reset tournament trophies, wins, losses
	for user in db_users:
		user.tournament_trophies = "0"
		user.tournament_wins = "0"
		user.tournament_losses = "0"

	#one commit for every player, so a failure can't leave the tournament half-ended
	try:
		db.session.commit()
	except Exception:
		db.session.rollback()
		raise

	Log("tournament", f"Tournament {tournament['tournament_id']} ended")
  
	#Next tournament
	tournament["tournament_id"] = int(tournament["tournament_id"]) + 1
	#add 14 days to end
	end_date = datetime.strptime(tournament["end_date"], "%Y-%m-%dT%H:%M:%S").timestamp()
	tournament["end_date"] = datetime.fromtimestamp(end_date + 60 * 60 * 24 * 14).strftime("%Y-%m-%dT%H:%M:%S")
 
	#save
	SaveTournamentData(tournament)
  
def Log(category, message):
	os.makedirs("data/persist/logs", exist_ok=True)
	date = datetime.now().strftime("%Y-%m-%d")
	time = datetime.now().strftime("%H:%M:%S")
	with open("data/persist/logs/" + date + ".txt", "a") as f:
		log = f"{time} - [{category.upper()}] - {message} \n"
		f.write(log)
		print(log)

#Create default admin if it doesn't exist and returns the password
#If it does exist, returns None
def CreateDefaultAdmin() -> str:
	db_user = Admin.query.filter_by(username="admin").first()
	if db_user is None:
		password = uuid.uuid4().hex
		db_user = Admin(username="admin", password=EncryptPassword(password))
		db.session.add(db_user)
		db.session.commit()
		return password
	return None

def AppSetup():
	with app.app_context():

		#create some needed folders
		os.makedirs("data/persist/tournament", exist_ok=True)
		os.makedirs("data/persist/logs", exist_ok=True)

		#create default game files
		if not os.path.exists("data/persist/version.txt"):
			with open("data/persist/version.txt", "w") as f:
				f.write("1.0.0")

		if not os.path.exists("data/persist/tournament/active.json"):
			with open("data/persist/tournament/active.json", "w") as f:
				#get current date and add 14 days
				end_date = datetime.now() + timedelta(days=14)
				json.dump({"tournament_id": 1, "end_date": end_date.strftime("%Y-%m-%dT%H:%M:%S")}, f)

		#Create database
		db.create_all()
		
		StartTournamentThread()

		#Create and show admin login if it doesn't exist
		admin_password = CreateDefaultAdmin()
		if admin_password is not None:
			print(f"Created 'admin' user with password: {admin_password}")

if __name__ == '__main__':
	AppSetup()
	app.run(debug=args.debug, port=args.port)
else:
	Log("server", "Starting server...")
	AppSetup()
 