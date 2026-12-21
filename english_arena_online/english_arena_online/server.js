const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const crypto = require('node:crypto');
const fs = require('node:fs');
const multer = require('multer');
const path = require('node:path');

const app = express();
const uploadDir = process.env.UPLOAD_DIR || path.join(__dirname,'uploads');
fs.mkdirSync(uploadDir,{recursive:true});
const upload = multer({
 storage: multer.diskStorage({
  destination: (_req,_file,cb)=>cb(null,uploadDir),
  filename: (_req,file,cb)=>cb(null,crypto.randomUUID()+({ 'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp' }[file.mimetype]||'.img'))
 }),
 limits:{fileSize:2*1024*1024,files:1},
 fileFilter:(_req,file,cb)=>cb(null,['image/jpeg','image/png','image/webp'].includes(file.mimetype))
});
const db = new Database(process.env.DB_PATH || path.join(__dirname, 'data', 'arena.sqlite'));
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT NOT NULL UNIQUE COLLATE NOCASE,
 password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS scores (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 test_type TEXT NOT NULL,
 score INTEGER NOT NULL,
 total INTEGER NOT NULL,
 reading INTEGER,
 listening INTEGER,
 writing INTEGER,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS scores_user_idx ON scores(user_id);
`);

const userColumns=db.prepare("PRAGMA table_info(users)").all().map(c=>c.name);
if(!userColumns.includes('display_name')) db.exec("ALTER TABLE users ADD COLUMN display_name TEXT");
if(!userColumns.includes('avatar_file')) db.exec("ALTER TABLE users ADD COLUMN avatar_file TEXT");

app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '20kb' }));
app.use(session({
 store: new SQLiteStore({ db: 'sessions.sqlite', dir: process.env.SESSION_DIR || path.join(__dirname,'data') }),
 secret: process.env.SESSION_SECRET || 'change-this-before-deploying-to-a-long-random-secret',
 resave: false, saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7*24*60*60*1000 }
}));
const authLimiter = rateLimit({windowMs:15*60*1000,limit:12,standardHeaders:true,legacyHeaders:false,message:{error:'Too many attempts. Please try again later.'}});
const scoreLimiter = rateLimit({windowMs:60*1000,limit:10,standardHeaders:true,legacyHeaders:false});
const usernamePattern = /^[a-zA-Z0-9_]{3,20}$/;
const hashPassword = (password, salt=crypto.randomBytes(16).toString('hex')) => {
 const hash=crypto.scryptSync(password,salt,64).toString('hex');
 return `${salt}:${hash}`;
};
const verifyPassword = (password,stored) => {
 const [salt,key]=stored.split(':');
 const actual=crypto.scryptSync(password,salt,64);
 const expected=Buffer.from(key,'hex');
 return actual.length===expected.length && crypto.timingSafeEqual(actual,expected);
};
const publicUser = user => ({id:user.id,username:user.username,displayName:user.display_name||user.username,avatarUrl:user.avatar_file?'/uploads/'+encodeURIComponent(user.avatar_file):'/default-avatar.svg'});
const requireAuth = (req,res,next) => req.session.userId ? next() : res.status(401).json({error:'Please sign in first.'});

app.post('/api/auth/register',authLimiter,(req,res)=>{
 const {username,password}=req.body||{};
 if(typeof username!=='string'||!usernamePattern.test(username)) return res.status(400).json({error:'Username must be 3–20 characters and use only letters, numbers or underscores.'});
 if(typeof password!=='string'||password.length<8||password.length>128) return res.status(400).json({error:'Password must be between 8 and 128 characters.'});
 try {
  const result=db.prepare('INSERT INTO users(username,password_hash) VALUES(?,?)').run(username,hashPassword(password));
  req.session.userId=Number(result.lastInsertRowid);
  res.json({user:{id:Number(result.lastInsertRowid),username}});
 } catch(e) { if(String(e.code).includes('SQLITE_CONSTRAINT')) return res.status(409).json({error:'That username is already taken.'}); throw e; }
});
app.post('/api/auth/login',authLimiter,(req,res)=>{
 const {username,password}=req.body||{};
 if(typeof username!=='string'||typeof password!=='string') return res.status(400).json({error:'Enter your username and password.'});
 const user=db.prepare('SELECT * FROM users WHERE username=? COLLATE NOCASE').get(username);
 if(!user||!verifyPassword(password,user.password_hash)) return res.status(401).json({error:'Incorrect username or password.'});
 req.session.regenerate(err=>{if(err)return res.status(500).json({error:'Could not start session.'});req.session.userId=user.id;res.json({user:publicUser(user)});});
});
app.post('/api/auth/logout',(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get('/api/auth/me',(req,res)=>{
 if(!req.session.userId)return res.json({user:null});
 const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId);
 res.json({user:user||null});
});

app.post('/api/profile',requireAuth,(req,res)=>{
 upload.single('avatar')(req,res,err=>{
  if(err){const msg=err.code==='LIMIT_FILE_SIZE'?'Avatar must be 2 MB or smaller.':'Please upload a PNG, JPG or WebP image.';return res.status(400).json({error:msg});}
  const displayName=String(req.body.displayName||'').trim();
  if(displayName.length<2||displayName.length>24)return res.status(400).json({error:'Display name must be 2–24 characters.'});
  const user=db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId);
  const avatarFile=req.file?req.file.filename:user.avatar_file;
  db.prepare('UPDATE users SET display_name=?,avatar_file=? WHERE id=?').run(displayName,avatarFile,req.session.userId);
  res.json({user:publicUser(db.prepare('SELECT * FROM users WHERE id=?').get(req.session.userId))});
 });
});

app.post('/api/scores',requireAuth,scoreLimiter,(req,res)=>{
 const {type,score,total,parts}=req.body||{};
 if(type!=='Full exam'||total!==60||!Number.isInteger(score)||score<0||score>60) return res.status(400).json({error:'Only valid full-exam scores out of 60 can be submitted.'});
 const safeParts=parts&&['reading','listening','writing'].every(k=>Number.isInteger(parts[k])&&parts[k]>=0&&parts[k]<=20)&&parts.reading+parts.listening+parts.writing===score;
 if(!safeParts)return res.status(400).json({error:'Section scores must add up to the total score.'});
 db.prepare('INSERT INTO scores(user_id,test_type,score,total,reading,listening,writing) VALUES(?,?,?,?,?,?,?)')
 .run(req.session.userId,'Full exam',score,60,parts.reading,parts.listening,parts.writing);
 res.json({ok:true});
});
app.get('/api/leaderboard',(req,res)=>{
 const entries=db.prepare(`
 SELECT u.username,u.display_name AS displayName,u.avatar_file,s.score,s.reading,s.listening,s.writing
 FROM scores s JOIN users u ON u.id=s.user_id
 WHERE s.test_type='Full exam' AND s.total=60
 AND s.id=(SELECT s2.id FROM scores s2 WHERE s2.user_id=s.user_id AND s2.test_type='Full exam' AND s2.total=60 ORDER BY s2.score DESC,s2.created_at ASC LIMIT 1)
 ORDER BY s.score DESC,s.created_at ASC LIMIT 50
 `).all().map((x,i)=>({...x,avatarUrl:x.avatar_file?'/uploads/'+encodeURIComponent(x.avatar_file):'/default-avatar.svg',rank:i+1}));
 res.json({entries});
});
app.use('/uploads',express.static(uploadDir,{dotfiles:'deny',index:false}));
app.use(express.static(path.join(__dirname,'public')));
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
const port=process.env.PORT||3000;
app.listen(port,()=>console.log(`English Arena running on port ${port}`));
