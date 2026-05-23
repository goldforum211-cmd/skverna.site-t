const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const multer = require('multer');
const { db, hashPwd } = require('./db');
const app = express();

app.use(express.static('public'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

const TG_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const ADMIN_KEY = process.env.ADMIN_KEY;
const knownChatIds = new Set();
const RANKS = ['Владелец','РП','Глав Админ','Старший Админ','Саппорт','Младший Админ','Участник'];
const STAFF_RANKS = ['Владелец','Глав Админ','Старший Админ','Саппорт','Младший Админ'];
const SENIOR_STAFF = ['Владелец','РП','Глав Админ'];
const CHAR_STATUSES = ['В игре','Ищу пару','Недоступен','Наблюдатель','Вне игры'];

// Uploads
const uploadsDir = path.join(__dirname, 'public', 'uploads');
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true });
const upload = multer({
    dest: uploadsDir,
    limits: { fileSize: 8 * 1024 * 1024 },
    fileFilter: (req, file, cb) => {
        if (/^image\//.test(file.mimetype)) cb(null, true);
        else cb(new Error('Только изображения'));
    }
});

function genToken() { return crypto.randomBytes(32).toString('hex'); }

function requireAuth(req, res, next) {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'Не авторизован' });
    db.get(`SELECT s.*, u.id as uid, u.username, u.rank, u.status
        FROM sessions s JOIN users u ON u.id = s.user_id
        WHERE s.token = ? AND (s.expires_at IS NULL OR s.expires_at > datetime('now'))`,
        [token], (err, row) => {
            if (err || !row) return res.status(401).json({ error: 'Сессия недействительна' });
            if (row.status !== 'approved') return res.status(403).json({ error: 'Аккаунт не одобрен' });
            req.user = row;
            next();
        });
}

function requireStaff(req, res, next) {
    requireAuth(req, res, () => {
        if (!STAFF_RANKS.includes(req.user.rank)) return res.status(403).json({ error: 'Недостаточно прав' });
        next();
    });
}

function requireSeniorStaff(req, res, next) {
    requireAuth(req, res, () => {
        if (!SENIOR_STAFF.includes(req.user.rank)) return res.status(403).json({ error: 'Требуется ранг Глав Админ или выше' });
        next();
    });
}

async function tgApiCall(method, body) {
    if (!TG_TOKEN) return null;
    try {
        const r = await fetch(`https://api.telegram.org/bot${TG_TOKEN}/${method}`, {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });
        return await r.json();
    } catch(e) { console.error('TG error:', e.message); return null; }
}

async function tgBootstrapChats() {
    if (!TG_TOKEN) return;
    try {
        const r = await fetch(`https://api.telegram.org/bot${TG_TOKEN}/getUpdates?limit=100&offset=-1`);
        const d = await r.json();
        (d.result || []).forEach(u => {
            const id = (u.message || u.callback_query?.message)?.chat?.id;
            if (id) knownChatIds.add(id);
        });
    } catch(e) {}
}

async function tgSend(text, replyMarkup) {
    if (!TG_TOKEN) return;
    if (knownChatIds.size === 0) await tgBootstrapChats();
    for (const chatId of knownChatIds) {
        const payload = { chat_id: chatId, text, parse_mode: 'HTML' };
        if (replyMarkup) payload.reply_markup = replyMarkup;
        await tgApiCall('sendMessage', payload);
    }
}

async function tgNotifyRegistration(userId, username, charName, about, howFound) {
    const text = `📝 <b>НОВАЯ АНКЕТА НА РЕГИСТРАЦИЮ</b>\n\n<b>Ник:</b> ${username}\n<b>Персонаж:</b> ${charName||'—'}\n<b>О себе:</b> ${about||'—'}\n<b>Откуда узнали:</b> ${howFound||'—'}`;
    const markup = { inline_keyboard: [[
        { text: '✅ Одобрить', callback_data: `approve:${userId}` },
        { text: '❌ Отклонить', callback_data: `reject:${userId}` }
    ]]};
    await tgSend(text, markup);
}

async function tgSetWebhook() {
    if (!TG_TOKEN) return;
    const domain = process.env.REPLIT_DEV_DOMAIN || process.env.REPLIT_DOMAINS?.split(',')[0];
    if (!domain) return;
    const url = `https://${domain}/api/tg`;
    const r = await tgApiCall('setWebhook', { url, allowed_updates: ['message','callback_query'] });
    if (r?.ok) console.log('TG webhook set:', url);
    else console.log('TG webhook result:', JSON.stringify(r));
}

setTimeout(() => { tgBootstrapChats().then(() => tgSetWebhook()); }, 2000);

/* ===== AUTH ===== */
app.post('/api/auth/register', (req, res) => {
    const { username, password, character_name, about, how_found } = req.body;
    if (!username || !password) return res.status(400).json({ error: 'Имя и пароль обязательны' });
    if (password.length < 6) return res.status(400).json({ error: 'Пароль минимум 6 символов' });
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = hashPwd(password, salt);
    db.run('INSERT INTO users (username, password_hash, salt, character_name, about, how_found) VALUES (?,?,?,?,?,?)',
        [username, hash, salt, character_name || '', about || '', how_found || ''],
        function(err) {
            if (err) return res.status(400).json({ error: 'Имя пользователя уже занято' });
            tgNotifyRegistration(this.lastID, username, character_name, about, how_found);
            res.json({ ok: true });
        });
});

app.post('/api/auth/login', (req, res) => {
    const { username, password } = req.body;
    db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
        if (!user) return res.status(401).json({ error: 'Неверное имя или пароль' });
        if (hashPwd(password, user.salt) !== user.password_hash)
            return res.status(401).json({ error: 'Неверное имя или пароль' });
        if (user.status === 'pending') return res.status(403).json({ error: 'Ваша анкета ещё на рассмотрении', status: 'pending' });
        if (user.status === 'rejected') return res.status(403).json({ error: 'Ваша анкета была отклонена', status: 'rejected' });
        const token = genToken();
        db.run("INSERT INTO sessions (token, user_id, expires_at) VALUES (?,?, datetime('now', '+1 year'))",
            [token, user.id], (err2) => {
                if (err2) return res.status(500).json({ error: 'Ошибка сервера' });
                res.json({ token, username: user.username, rank: user.rank, id: user.id, char_status: user.char_status });
            });
    });
});

app.post('/api/auth/logout', (req, res) => {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    db.run('DELETE FROM sessions WHERE token = ?', [token]);
    res.json({ ok: true });
});

/* ===== TELEGRAM WEBHOOK ===== */
app.post('/api/tg', (req, res) => {
    const update = req.body;
    const chatId = update.message?.chat?.id || update.callback_query?.message?.chat?.id;
    if (chatId) knownChatIds.add(chatId);

    if (update.message?.text) {
        tgApiCall('sendMessage', { chat_id: chatId, text: '✅ Бот активен. Заявки будут приходить сюда.', parse_mode: 'HTML' });
    }

    const cb = update.callback_query;
    if (cb) {
        const [action, userId] = (cb.data || '').split(':');
        const cbChatId = cb.message.chat.id;
        const msgId = cb.message.message_id;
        if (action === 'approve' || action === 'reject') {
            const newStatus = action === 'approve' ? 'approved' : 'rejected';
            const newRank = action === 'approve' ? 'Участник' : null;
            const sql = newRank
                ? "UPDATE users SET status=?, rank=? WHERE id=? AND status='pending'"
                : "UPDATE users SET status=? WHERE id=? AND status='pending'";
            const params = newRank ? [newStatus, newRank, userId] : [newStatus, userId];
            db.run(sql, params, function(err) {
                const changed = !err && this.changes > 0;
                tgApiCall('answerCallbackQuery', {
                    callback_query_id: cb.id,
                    text: changed ? (action === 'approve' ? '✅ Пользователь одобрен!' : '❌ Пользователь отклонён!') : 'Уже обработано или не найдено',
                    show_alert: true
                });
                if (changed) {
                    const statusText = action === 'approve' ? '✅ <b>ОДОБРЕНО</b>' : '❌ <b>ОТКЛОНЕНО</b>';
                    tgApiCall('editMessageText', {
                        chat_id: cbChatId, message_id: msgId,
                        text: cb.message.text + '\n\n' + statusText,
                        parse_mode: 'HTML', reply_markup: { inline_keyboard: [] }
                    });
                }
            });
        }
    }
    res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req, res) => {
    db.get('SELECT id, username, rank, status, char_status, character_name, about, created_at FROM users WHERE id = ?',
        [req.user.uid], (err, user) => res.json(user));
});

app.put('/api/auth/profile', requireAuth, (req, res) => {
    if (!STAFF_RANKS.includes(req.user.rank))
        return res.status(403).json({ error: 'need_request' });
    const { character_name, about } = req.body;
    db.run('UPDATE users SET character_name=?, about=? WHERE id=?',
        [character_name || '', about || '', req.user.uid],
        (err) => { if (err) return res.status(500).json({ error: err.message }); res.json({ ok: true }); });
});

app.put('/api/auth/status', requireAuth, (req, res) => {
    const { char_status } = req.body;
    if (!CHAR_STATUSES.includes(char_status)) return res.status(400).json({ error: 'Неверный статус' });
    db.run('UPDATE users SET char_status=? WHERE id=?', [char_status, req.user.uid],
        (err) => { if (err) return res.status(500).json({ error: err.message }); res.json({ ok: true }); });
});

/* ===== UPLOAD ===== */
app.post('/api/upload', requireAuth, upload.single('image'), (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'Файл не выбран' });
    const ext = path.extname(req.file.originalname).toLowerCase() || '.jpg';
    const filename = req.file.filename + ext;
    try {
        fs.renameSync(req.file.path, path.join(uploadsDir, filename));
        res.json({ url: '/uploads/' + filename });
    } catch (e) {
        res.status(500).json({ error: e.message });
    }
});

/* ===== ADMIN ===== */
app.get('/api/admin/pending', requireStaff, (req, res) => {
    db.all("SELECT id,username,character_name,about,how_found,created_at FROM users WHERE status='pending' ORDER BY id DESC",
        [], (err, rows) => res.json(rows));
});

app.get('/api/admin/users', requireStaff, (req, res) => {
    db.all("SELECT id,username,rank,status,char_status,character_name,created_at FROM users ORDER BY id ASC",
        [], (err, rows) => res.json(rows));
});

app.post('/api/admin/users/:id/approve', requireStaff, (req, res) => {
    const rank = (req.body.rank && RANKS.includes(req.body.rank)) ? req.body.rank : 'Участник';
    db.run("UPDATE users SET status='approved', rank=? WHERE id=?", [rank, req.params.id],
        (err) => { if (err) return res.status(500).json({ error: err.message }); res.json({ ok: true }); });
});

app.post('/api/admin/users/:id/reject', requireStaff, (req, res) => {
    db.run("UPDATE users SET status='rejected' WHERE id=?", [req.params.id],
        (err) => { if (err) return res.status(500).json({ error: err.message }); res.json({ ok: true }); });
});

app.delete('/api/admin/users/:id', requireStaff, (req, res) => {
    if (req.params.id == 1) return res.status(403).json({ error: 'Нельзя удалить владельца' });
    db.run('DELETE FROM sessions WHERE user_id=?', [req.params.id], () => {
        db.run('DELETE FROM users WHERE id=?', [req.params.id],
            (err) => res.json({ ok: !err }));
    });
});

app.post('/api/admin/users/:id/rank', (req, res) => {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    db.get('SELECT u.rank FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?', [token], (err, row) => {
        if (!row || row.rank !== 'Владелец') return res.status(403).json({ error: 'Только Владелец может менять ранги' });
        const { rank } = req.body;
        if (!RANKS.includes(rank)) return res.status(400).json({ error: 'Неверный ранг' });
        db.run('UPDATE users SET rank=? WHERE id=?', [rank, req.params.id],
            (err2) => res.json({ ok: true }));
    });
});

/* ===== PROFILE EDITING ===== */
app.post('/api/profile-edits', requireAuth, (req, res) => {
    const { character_name, about } = req.body;
    db.run('INSERT INTO profile_edits (user_id, character_name, about) VALUES (?,?,?)',
        [req.user.uid, character_name || '', about || ''],
        function(err) { if (err) return res.status(500).json({ error: err.message }); res.json({ ok: true }); });
});

app.get('/api/admin/profile-edits', requireStaff, (req, res) => {
    db.all(`SELECT pe.*, u.username FROM profile_edits pe JOIN users u ON u.id=pe.user_id
        WHERE pe.status='pending' ORDER BY pe.id DESC`,
        [], (err, rows) => res.json(rows));
});

app.post('/api/admin/profile-edits/:id/approve', requireStaff, (req, res) => {
    db.get('SELECT * FROM profile_edits WHERE id=?', [req.params.id], (err, edit) => {
        if (!edit) return res.status(404).json({ error: 'Не найдено' });
        db.run('UPDATE users SET character_name=?, about=? WHERE id=?',
            [edit.character_name, edit.about, edit.user_id], () => {
                db.run("UPDATE profile_edits SET status='approved' WHERE id=?", [req.params.id],
                    () => res.json({ ok: true }));
            });
    });
});

app.post('/api/admin/profile-edits/:id/reject', requireStaff, (req, res) => {
    db.run("UPDATE profile_edits SET status='rejected' WHERE id=?", [req.params.id],
        () => res.json({ ok: true }));
});

/* ===== FORUM BOARDS ===== */
app.get('/api/boards', (req, res) => {
    db.all(`SELECT b.*, COUNT(t.id) as thread_count FROM forum_boards b
        LEFT JOIN forum_threads t ON t.board_id=b.id GROUP BY b.id ORDER BY b.id`,
        [], (err, rows) => res.json(rows));
});

app.get('/api/boards/:id/threads', (req, res) => {
    db.all(`SELECT t.*, COUNT(m.id) as reply_count FROM forum_threads t
        LEFT JOIN forum_messages m ON m.thread_id=t.id WHERE t.board_id=?
        GROUP BY t.id ORDER BY t.id DESC`, [req.params.id],
        (err, rows) => res.json(rows));
});

app.post('/api/boards/:id/threads', requireSeniorStaff, (req, res) => {
    const { title, content, cover_image } = req.body;
    if (!title || !content) return res.status(400).json({ error: 'Заголовок и текст обязательны' });
    const author = req.user.username;
    const authorRank = req.user.rank;
    db.run('INSERT INTO forum_threads (board_id,title,author,cover_image) VALUES (?,?,?,?)',
        [req.params.id, title, author, cover_image || ''],
        function(err) {
            if (err) return res.status(500).json({ error: err.message });
            const tid = this.lastID;
            db.run('INSERT INTO forum_messages (thread_id,author,author_rank,content) VALUES (?,?,?,?)',
                [tid, author, authorRank, content],
                (e2) => { if (e2) return res.status(500).json({ error: e2.message }); res.json({ id: tid }); });
        });
});

app.put('/api/threads/:id', requireSeniorStaff, (req, res) => {
    const { title, cover_image } = req.body;
    if (!title) return res.status(400).json({ error: 'Заголовок обязателен' });
    db.run('UPDATE forum_threads SET title=?, cover_image=? WHERE id=?',
        [title, cover_image || '', req.params.id],
        (err) => { if (err) return res.status(500).json({ error: err.message }); res.json({ ok: true }); });
});

app.delete('/api/threads/:id', requireStaff, (req, res) => {
    db.run('DELETE FROM forum_messages WHERE thread_id=?', [req.params.id], () => {
        db.run('DELETE FROM forum_threads WHERE id=?', [req.params.id],
            (err) => res.json({ ok: !err }));
    });
});

app.get('/api/threads/:id/messages', (req, res) => {
    db.all('SELECT * FROM forum_messages WHERE thread_id=? ORDER BY id ASC', [req.params.id],
        (err, rows) => res.json(rows));
});

app.post('/api/threads/:id/messages', requireAuth, (req, res) => {
    const { content } = req.body;
    if (!content) return res.status(400).json({ error: 'Сообщение не может быть пустым' });
    db.run('INSERT INTO forum_messages (thread_id,author,author_rank,content) VALUES (?,?,?,?)',
        [req.params.id, req.user.username, req.user.rank, content],
        function(e) { if (e) return res.status(500).json({ error: e.message }); res.json({ id: this.lastID }); });
});

app.delete('/api/messages/:id', requireStaff, (req, res) => {
    db.run('DELETE FROM forum_messages WHERE id=?', [req.params.id],
        (err) => res.json({ ok: !err }));
});

/* ===== PROFILES ===== */
app.get('/api/profiles', (req, res) => {
    db.all('SELECT * FROM profiles ORDER BY name ASC', [], (err, rows) => res.json(rows));
});
app.post('/api/profiles', requireStaff, (req, res) => {
    const { name, age, room, status, notes } = req.body;
    if (!name) return res.status(400).json({ error: 'Имя обязательно' });
    db.run('INSERT INTO profiles (name,age,room,status,notes) VALUES (?,?,?,?,?)',
        [name, age||'', room||'', status||'Активный', notes||''],
        function(err) { if (err) return res.status(500).json({ error: err.message }); res.json({ id: this.lastID }); });
});
app.delete('/api/profiles/:id', requireStaff, (req, res) => {
    db.run('DELETE FROM profiles WHERE id=?', [req.params.id],
        function(err) { res.json({ deleted: this.changes }); });
});

/* ===== APPLY ===== */
app.post('/api/apply', async (req, res) => {
    const { name, age, about, reason } = req.body;
    if (!name || !reason) return res.status(400).json({ error: 'Имя и причина обязательны' });
    db.run('INSERT INTO applications (name,age,about,reason) VALUES (?,?,?,?)',
        [name, age||'', about||'', reason],
        async function(err) {
            if (err) return res.status(500).json({ error: err.message });
            await tgSend(`📋 <b>НОВАЯ ЗАЯВКА В ИНТЕРНАТ «СКВЕРНА»</b>\n\n<b>Имя:</b> ${name}\n<b>Возраст:</b> ${age||'—'}\n<b>О себе:</b> ${about||'—'}\n<b>Причина:</b> ${reason}`);
            res.json({ ok: true });
        });
});

/* ===== MAIN PAGE ===== */
app.get('/', (req, res) => {
    res.send(`<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Интернат «Скверна»</title>
<link rel="stylesheet" href="/style.css">
</head>
<body>

<div class="hero">
    <img class="hero-img" src="https://picsum.photos/seed/skverna/860/240" alt="" />
    <div class="hero-overlay"></div>
    <div class="hero-text">
        <h1>ИНТЕРНАТ «СКВЕРНА»</h1>
        <p class="date">АРХИВНЫЙ ФОНД №013</p>
    </div>
</div>

<div class="paper">
    <nav>
        <div class="nav-main">
            <a onclick="showView('forum')">Форум</a> |
            <a onclick="showView('profiles')">Личные дела</a> |
            <a onclick="showView('apply')">Заявка</a> |
            <a onclick="showView('rules')">Устав</a> |
            <span id="adminLink" style="display:none;"><a onclick="showView('admin')">Панель</a> | </span>
        </div>
        <div class="nav-user" id="navUser">
            <a onclick="showView('login')">Войти</a>
            <span class="nav-sep">|</span>
            <a onclick="showView('register')">Регистрация</a>
        </div>
    </nav>

    <!-- GATE -->
    <div id="view-gate" class="view active">
        <div style="text-align:center;padding:48px 20px;">
            <div style="font-size:3em;margin-bottom:16px;">🔒</div>
            <div class="section-title" style="text-align:center;margin-bottom:14px;">Доступ ограничен</div>
            <p style="font-size:0.86em;color:#6b4c2a;margin-bottom:8px;line-height:1.8;letter-spacing:1px;">
                Форум интерната «Скверна» закрыт для посторонних.<br>
                Войдите или подайте анкету на вступление.
            </p>
            <div style="display:flex;gap:12px;justify-content:center;margin-top:24px;flex-wrap:wrap;">
                <button class="btn" onclick="showView('login')">Войти в систему</button>
                <button class="btn-ghost" onclick="showView('register')">Подать анкету</button>
            </div>
        </div>
    </div>

    <!-- FORUM: boards -->
    <div id="view-forum" class="view">
        <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:14px;flex-wrap:wrap;gap:8px;">
            <div class="section-title" style="margin-bottom:0;border-bottom:none;padding-bottom:0;">Разделы форума</div>
            <div id="forumNewThreadBtn" style="display:none;">
                <button class="btn" onclick="toggleForumNewThread()">+ Создать тему</button>
            </div>
        </div>
        <div id="forumNewThreadForm" style="display:none;border:1px solid #8b6540;padding:18px;margin-bottom:20px;background:#fdf2d0;">
            <div class="section-title" style="font-size:0.85em;margin-bottom:14px;">Новая тема</div>
            <div class="form-group">
                <label>Раздел форума</label>
                <select id="fn_board" class="rank-select" style="width:100%;padding:8px;font-size:0.9em;"></select>
            </div>
            <div class="form-group"><label>Заголовок темы</label><input type="text" id="fn_title" placeholder="Название темы..." /></div>
            <div class="form-group"><label>Первое сообщение</label><textarea id="fn_content" rows="5" placeholder="Текст первого поста..."></textarea></div>
            <div class="form-group">
                <label>Обложка <span style="font-size:0.8em;color:#8b6540;">(необязательно)</span></label>
                <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                    <input type="text" id="fn_cover" placeholder="https://... или /uploads/..." style="flex:1;" />
                    <label class="btn-ghost" style="cursor:pointer;margin:0;white-space:nowrap;">
                        📷 Загрузить
                        <input type="file" accept="image/*" style="display:none;" onchange="uploadCover(this,'fn_cover')" />
                    </label>
                </div>
                <div id="fn_cover_preview" style="margin-top:8px;display:none;">
                    <img id="fn_cover_img" src="" style="max-width:100%;max-height:100px;border:1px solid #c8a87a;" />
                </div>
            </div>
            <div id="fn_error" class="error-box"></div>
            <div style="display:flex;gap:8px;">
                <button class="btn" onclick="submitThreadFromForum()">Опубликовать</button>
                <button class="btn-ghost" onclick="toggleForumNewThread()">Отмена</button>
            </div>
        </div>
        <div class="board-grid" id="boardGrid"></div>
    </div>

    <!-- FORUM: threads -->
    <div id="view-threads" class="view">
        <div class="breadcrumb"><span onclick="showView('forum')">▸ Форум</span> / <span id="breadBoard"></span></div>
        <div class="section-title" id="boardTitle"></div>
        <p id="boardDesc" style="font-size:0.82em;color:#6b4c2a;margin-bottom:14px;letter-spacing:1px;"></p>
        <div id="newThreadBtn" style="display:none;margin-bottom:16px;">
            <button class="btn" onclick="showNewThread()">+ Новая тема</button>
        </div>
        <div id="threadList"></div>
        <div id="newThreadForm" style="display:none;margin-top:20px;border-top:1px solid #8b6540;padding-top:16px;">
            <div class="section-title" style="font-size:0.9em;margin-bottom:14px;">Создать тему</div>
            <div class="form-group"><label>Заголовок темы</label><input type="text" id="nt_title" placeholder="Название темы..." /></div>
            <div class="form-group"><label>Первое сообщение</label><textarea id="nt_content" rows="5" placeholder="Текст первого поста..."></textarea></div>
            <div class="form-group">
                <label>Обложка темы <span style="font-size:0.8em;color:#8b6540;">(URL или загрузить)</span></label>
                <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                    <input type="text" id="nt_cover" placeholder="https://... или /uploads/..." style="flex:1;" />
                    <label class="btn-ghost" style="cursor:pointer;margin:0;white-space:nowrap;">
                        📷 Загрузить
                        <input type="file" accept="image/*" style="display:none;" onchange="uploadCover(this,'nt_cover')" />
                    </label>
                </div>
                <div id="nt_cover_preview" style="margin-top:8px;display:none;">
                    <img id="nt_cover_img" src="" style="max-width:100%;max-height:120px;border:1px solid #c8a87a;" />
                </div>
            </div>
            <div id="nt_error" class="error-box"></div>
            <div style="display:flex;gap:8px;">
                <button class="btn" onclick="submitThread()">Опубликовать</button>
                <button class="btn-ghost" onclick="document.getElementById('newThreadForm').style.display='none'">Отмена</button>
            </div>
        </div>
        <div id="editThreadForm" style="display:none;margin-top:16px;border-top:1px solid #8b6540;padding-top:16px;">
            <div class="section-title" style="font-size:0.9em;margin-bottom:14px;">Редактировать тему</div>
            <input type="hidden" id="et_id" />
            <div class="form-group"><label>Заголовок темы</label><input type="text" id="et_title" /></div>
            <div class="form-group">
                <label>Обложка темы</label>
                <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                    <input type="text" id="et_cover" placeholder="https://... или /uploads/..." style="flex:1;" />
                    <label class="btn-ghost" style="cursor:pointer;margin:0;white-space:nowrap;">
                        📷 Загрузить
                        <input type="file" accept="image/*" style="display:none;" onchange="uploadCover(this,'et_cover')" />
                    </label>
                    <button class="btn-ghost" onclick="document.getElementById('et_cover').value='';document.getElementById('et_cover_preview').style.display='none'">✕ Убрать</button>
                </div>
                <div id="et_cover_preview" style="margin-top:8px;display:none;">
                    <img id="et_cover_img" src="" style="max-width:100%;max-height:120px;border:1px solid #c8a87a;" />
                </div>
            </div>
            <div id="et_error" class="error-box"></div>
            <div style="display:flex;gap:8px;">
                <button class="btn" onclick="submitThreadEdit()">Сохранить</button>
                <button class="btn-ghost" onclick="document.getElementById('editThreadForm').style.display='none'">Отмена</button>
            </div>
        </div>
    </div>

    <!-- FORUM: messages -->
    <div id="view-messages" class="view">
        <div class="breadcrumb">
            <span onclick="showView('forum')">▸ Форум</span> /
            <span id="breadBoard2" onclick="backToBoard()"></span> /
            <span id="breadThread"></span>
        </div>
        <div class="section-title" id="threadTitle"></div>
        <div id="messageList"></div>
        <div class="reply-form">
            <div class="section-title" style="font-size:0.9em;">Ответить</div>
            <div id="msg_userinfo" style="font-size:0.8em;color:#5a3e20;margin-bottom:10px;letter-spacing:1px;"></div>
            <div class="form-group"><textarea id="msg_content" rows="4" placeholder="Ваше сообщение..."></textarea></div>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <button class="btn" onclick="submitMessage()">Отправить</button>
                <label class="btn-ghost" style="cursor:pointer;margin:0;">
                    📷 Фото
                    <input type="file" accept="image/*" style="display:none;" onchange="uploadPhoto(this)" id="photoInput" />
                </label>
                <span id="uploadStatus" style="font-size:0.76em;color:#6b4c2a;display:none;">Загрузка...</span>
            </div>
        </div>
    </div>

    <!-- PROFILES -->
    <div id="view-profiles" class="view">
        <div class="section-title">Картотека воспитанников</div>
        <div id="profileAddForm" style="display:none;margin-bottom:20px;">
            <div class="flex-row" style="margin-bottom:10px;">
                <div class="form-group"><label>Имя Фамилия *</label><input type="text" id="p_name" /></div>
                <div class="form-group"><label>Возраст</label><input type="text" id="p_age" /></div>
                <div class="form-group"><label>Комната</label><input type="text" id="p_room" /></div>
                <div class="form-group"><label>Статус</label>
                    <select id="p_status"><option>Активный</option><option>Отчислен</option><option>Пропал</option></select>
                </div>
            </div>
            <div class="form-group"><label>Примечания</label><textarea id="p_notes" rows="3"></textarea></div>
            <button class="btn" onclick="submitProfile()">Добавить дело</button>
        </div>
        <input id="profileSearch" placeholder="Поиск по имени..." oninput="filterProfiles()" />
        <div id="profileCount" style="font-size:0.78em;color:#6b4c2a;margin-bottom:10px;"></div>
        <div id="profileList"></div>
    </div>

    <!-- APPLY -->
    <div id="view-apply" class="view">
        <div class="apply-hero">
            <img src="https://picsum.photos/seed/letter/860/140" alt="" />
            <div class="apply-hero-overlay"><span>Заявка в интернат</span></div>
        </div>
        <p style="font-size:0.82em;color:#6b4c2a;margin-bottom:16px;letter-spacing:1px;">Заполните анкету. Администрация рассмотрит вашу кандидатуру.</p>
        <div class="form-group"><label>Имя Фамилия *</label><input type="text" id="ap_name" /></div>
        <div class="form-group"><label>Возраст</label><input type="text" id="ap_age" /></div>
        <div class="form-group"><label>О себе</label><textarea id="ap_about" rows="3"></textarea></div>
        <div class="form-group"><label>Причина поступления *</label><textarea id="ap_reason" rows="4"></textarea></div>
        <button class="btn" onclick="submitApplication()">Отправить заявку</button>
        <div class="success-box" id="applySuccess">✓ Заявка отправлена. Ожидайте ответа администрации.</div>
    </div>

    <!-- RULES -->
    <div id="view-rules" class="view">
        <div class="section-title">Устав</div>
        <table>
            <tr><th>Пункт</th><th>Описание</th></tr>
            <tr><td>1.1</td><td>Соблюдение ФЗ «Об образовании»</td></tr>
            <tr><td>1.2</td><td>Запрет на распространение запрещённого контента</td></tr>
            <tr><td>1.3</td><td>Конфиденциальность личных данных (152-ФЗ)</td></tr>
            <tr><td>2.1</td><td>Отбой строго в 22:00. Выход из корпуса запрещён.</td></tr>
            <tr><td>2.2</td><td>Посещение подвала без разрешения — карцер на 3 дня.</td></tr>
            <tr><td>3.1</td><td>Переписка с внешним миром только через директора.</td></tr>
        </table>
    </div>

    <!-- LOGIN -->
    <div id="view-login" class="view">
        <div class="auth-box">
            <div class="section-title" style="text-align:center;">Вход в систему</div>
            <div id="login_error" class="error-box"></div>
            <div class="form-group"><label>Имя пользователя</label><input type="text" id="l_username" /></div>
            <div class="form-group"><label>Пароль</label><input type="password" id="l_password" onkeydown="if(event.key==='Enter')doLogin()" /></div>
            <button class="btn" onclick="doLogin()" style="width:100%;margin-bottom:12px;">Войти</button>
            <p style="text-align:center;font-size:0.8em;color:#6b4c2a;">Нет аккаунта? <a onclick="showView('register')" style="cursor:pointer;color:#5a3e20;">Подать анкету</a></p>
        </div>
    </div>

    <!-- REGISTER -->
    <div id="view-register" class="view">
        <div class="auth-box">
            <div class="section-title" style="text-align:center;">Анкета на вступление</div>
            <p style="font-size:0.8em;color:#6b4c2a;margin-bottom:16px;text-align:center;letter-spacing:1px;">Заявка будет рассмотрена администрацией.</p>
            <div id="reg_error" class="error-box"></div>
            <div class="form-group"><label>Имя пользователя *</label><input type="text" id="r_username" placeholder="Ник в системе" /></div>
            <div class="form-group"><label>Пароль *</label><input type="password" id="r_password" placeholder="Минимум 6 символов" /></div>
            <div class="form-group"><label>Подтвердить пароль *</label><input type="password" id="r_password2" /></div>
            <div class="form-group"><label>Имя персонажа</label><input type="text" id="r_charname" placeholder="Имя вашего РП-персонажа" /></div>
            <div class="form-group"><label>О персонаже</label><textarea id="r_about" rows="4" placeholder="Характер, внешность, история..."></textarea></div>
            <div class="form-group"><label>Откуда узнали об интернате?</label><textarea id="r_howfound" rows="2"></textarea></div>
            <button class="btn" onclick="doRegister()" style="width:100%;margin-bottom:12px;">Подать анкету</button>
        </div>
    </div>

    <!-- PROFILE -->
    <div id="view-profile" class="view">
        <div class="profile-hero">
            <div class="profile-avatar" id="profileAvatar">👤</div>
            <div class="profile-username" id="profileUsername"></div>
            <div id="profileRankBadge" style="margin-bottom:6px;"></div>
            <div id="profileCharStatus" style="margin-bottom:6px;"></div>
            <p id="profileCharName" style="font-size:0.82em;color:#6b4c2a;letter-spacing:1px;"></p>
        </div>
        <div id="profileAbout" style="font-size:0.88em;line-height:1.6;color:#3c2010;margin-bottom:18px;"></div>

        <div style="margin-bottom:14px;">
            <label style="font-size:0.76em;letter-spacing:2px;text-transform:uppercase;color:#5a3e20;display:block;margin-bottom:4px;">Статус персонажа</label>
            <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
                <select id="charStatusSelect" class="rank-select" style="font-size:0.85em;padding:6px 8px;">
                    <option>В игре</option>
                    <option>Ищу пару</option>
                    <option>Недоступен</option>
                    <option>Наблюдатель</option>
                    <option>Вне игры</option>
                </select>
                <button class="btn-small" onclick="saveCharStatus()">Сохранить</button>
                <span id="statusSaved" style="font-size:0.76em;color:#3a7a3a;display:none;">✓</span>
            </div>
        </div>

        <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:20px;">
            <button class="btn-ghost" onclick="toggleEditForm()">✏ Редактировать профиль</button>
            <button class="btn-ghost" onclick="doLogout()">Выйти из системы</button>
        </div>
        <div id="profileEditForm" style="display:none;border-top:1px solid #c8a87a;padding-top:18px;">
            <div class="section-title" style="font-size:0.9em;">Изменить профиль</div>
            <div id="pedit_notice" style="font-size:0.78em;color:#6b4c2a;letter-spacing:1px;margin-bottom:12px;display:none;"></div>
            <div class="form-group"><label>Имя персонажа</label><input type="text" id="pe_charname" /></div>
            <div class="form-group"><label>О персонаже</label><textarea id="pe_about" rows="4" placeholder="Характер, внешность, история..."></textarea></div>
            <div id="pedit_error" class="error-box"></div>
            <div id="pedit_success" class="success-box"></div>
            <button class="btn" onclick="submitProfileEdit()">Сохранить</button>
        </div>
    </div>

    <!-- ADMIN PANEL -->
    <div id="view-admin" class="view">
        <div class="section-title">Панель управления</div>
        <div class="admin-tabs">
            <button class="admin-tab active" onclick="switchAdminTab('pending')">Заявки</button>
            <button class="admin-tab" onclick="switchAdminTab('users')">Пользователи</button>
            <button class="admin-tab" onclick="switchAdminTab('edits')">Правки профилей</button>
        </div>
        <div id="atab-pending" class="admin-tab-content active">
            <div id="pendingList"><p class="empty-state">Загрузка...</p></div>
        </div>
        <div id="atab-users" class="admin-tab-content">
            <div id="userList"><p class="empty-state">Загрузка...</p></div>
        </div>
        <div id="atab-edits" class="admin-tab-content">
            <div id="editsList"><p class="empty-state">Загрузка...</p></div>
        </div>
    </div>
</div>

<script>
let currentUser = null;
let currentBoardId = null;
let currentThreadId = null;
let currentBoardTitle = '';
let allProfiles = [];

function getToken() { return localStorage.getItem('skvernaToken'); }

function escapeHtml(s) {
    if (!s) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

function rankBadge(rank) {
    if (!rank) return '';
    const cls = 'rank rank-' + CSS.escape(rank);
    return \`<span class="\${cls}">\${escapeHtml(rank)}</span>\`;
}

function charStatusBadge(s) {
    if (!s) return '';
    const colors = {
        'В игре': '#3a7a3a',
        'Ищу пару': '#7a3a6a',
        'Недоступен': '#7a3a3a',
        'Наблюдатель': '#3a5a7a',
        'Вне игры': '#5a5a5a'
    };
    const c = colors[s] || '#5a5a5a';
    return \`<span style="font-size:0.72em;border:1px solid \${c};color:\${c};padding:1px 7px;letter-spacing:1px;">\${escapeHtml(s)}</span>\`;
}

function isImageUrl(url) {
    const u = url.toLowerCase().split('?')[0];
    if (u.startsWith('/uploads/')) return true;
    if (!u.startsWith('http://') && !u.startsWith('https://')) return false;
    return u.endsWith('.jpg') || u.endsWith('.jpeg') || u.endsWith('.png') ||
           u.endsWith('.gif') || u.endsWith('.webp');
}

function renderContent(text) {
    return text.split('\\n').map(line => {
        const t = line.trim();
        if (t && isImageUrl(t)) {
            return \`<img src="\${escapeHtml(t)}" style="max-width:100%;max-height:420px;display:block;margin:4px 0;border:1px solid #c8a87a;" loading="lazy" />\`;
        }
        return escapeHtml(line);
    }).join('\\n');
}

const GATED_VIEWS = ['forum','threads','messages','profiles','admin','profile'];

function showView(name) {
    if (GATED_VIEWS.includes(name) && !currentUser) {
        document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
        document.getElementById('view-gate').classList.add('active');
        return;
    }
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.getElementById('view-' + name).classList.add('active');
    if (name === 'forum') loadBoards();
    if (name === 'profiles') loadProfiles();
    if (name === 'admin') loadAdminPanel();
    if (name === 'profile') renderUserProfile();
}

async function checkAuth() {
    const token = getToken();
    if (!token) return;
    const res = await fetch('/api/auth/me', { headers: { Authorization: 'Bearer ' + token } });
    if (res.ok) {
        currentUser = await res.json();
        updateNavUser();
    } else {
        localStorage.removeItem('skvernaToken');
    }
}

function isStaff(user) {
    return user && ['Владелец','РП','Глав Админ','Старший Админ','Саппорт','Младший Админ'].includes(user.rank);
}

function isSeniorStaff(user) {
    return user && ['Владелец','РП','Глав Админ'].includes(user.rank);
}

function updateNavUser() {
    const el = document.getElementById('navUser');
    const adminLink = document.getElementById('adminLink');
    if (currentUser) {
        adminLink.style.display = isStaff(currentUser) ? 'inline' : 'none';
        el.innerHTML = \`\${rankBadge(currentUser.rank)} \${charStatusBadge(currentUser.char_status)} <a onclick="showView('profile')" style="cursor:pointer;">\${escapeHtml(currentUser.username)}</a> <span class="nav-sep">|</span> <a onclick="doLogout()">Выйти</a>\`;
        const msgUserInfo = document.getElementById('msg_userinfo');
        if (msgUserInfo) msgUserInfo.textContent = 'Пишет: ' + currentUser.username + ' · ' + currentUser.rank;
    } else {
        adminLink.style.display = 'none';
        el.innerHTML = \`<a onclick="showView('login')">Войти</a><span class="nav-sep">|</span><a onclick="showView('register')">Регистрация</a>\`;
    }
}

/* ===== AUTH ===== */
async function doLogin() {
    const username = document.getElementById('l_username').value.trim();
    const password = document.getElementById('l_password').value;
    const err = document.getElementById('login_error');
    err.style.display = 'none';
    const res = await fetch('/api/auth/login', { method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }) });
    const data = await res.json();
    if (!res.ok) { err.textContent = data.error; err.style.display = 'block'; return; }
    localStorage.setItem('skvernaToken', data.token);
    currentUser = data;
    updateNavUser();
    showView('forum');
}

async function doRegister() {
    const username = document.getElementById('r_username').value.trim();
    const password = document.getElementById('r_password').value;
    const password2 = document.getElementById('r_password2').value;
    const err = document.getElementById('reg_error');
    err.style.display = 'none';
    if (password !== password2) { err.textContent = 'Пароли не совпадают'; err.style.display = 'block'; return; }
    const res = await fetch('/api/auth/register', { method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            username, password,
            character_name: document.getElementById('r_charname').value.trim(),
            about: document.getElementById('r_about').value.trim(),
            how_found: document.getElementById('r_howfound').value.trim()
        }) });
    const data = await res.json();
    if (!res.ok) { err.textContent = data.error; err.style.display = 'block'; return; }
    ['r_username','r_password','r_password2','r_charname','r_about','r_howfound'].forEach(id => document.getElementById(id).value = '');
    showRegModal();
}

async function doLogout() {
    const token = getToken();
    if (token) await fetch('/api/auth/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
    localStorage.removeItem('skvernaToken');
    currentUser = null;
    updateNavUser();
    document.querySelectorAll('.view').forEach(v => v.classList.remove('active'));
    document.getElementById('view-gate').classList.add('active');
}

function renderUserProfile() {
    if (!currentUser) { showView('login'); return; }
    document.getElementById('profileUsername').textContent = currentUser.username;
    document.getElementById('profileRankBadge').innerHTML = rankBadge(currentUser.rank);
    document.getElementById('profileCharStatus').innerHTML = charStatusBadge(currentUser.char_status);
    document.getElementById('profileAvatar').textContent = currentUser.username[0].toUpperCase();
    document.getElementById('profileCharName').textContent = currentUser.character_name ? 'Персонаж: ' + currentUser.character_name : '';
    document.getElementById('profileAbout').textContent = currentUser.about || '';
    document.getElementById('profileEditForm').style.display = 'none';
    document.getElementById('pe_charname').value = currentUser.character_name || '';
    document.getElementById('pe_about').value = currentUser.about || '';
    const sel = document.getElementById('charStatusSelect');
    if (sel) sel.value = currentUser.char_status || 'В игре';
    const notice = document.getElementById('pedit_notice');
    notice.style.display = 'block';
    notice.textContent = isStaff(currentUser) ? '✓ Изменения применяются сразу.' : '⚠ Ваши изменения уйдут на одобрение администрации.';
}

async function saveCharStatus() {
    const char_status = document.getElementById('charStatusSelect').value;
    const res = await fetch('/api/auth/status', { method: 'PUT',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
        body: JSON.stringify({ char_status }) });
    if (res.ok) {
        currentUser.char_status = char_status;
        updateNavUser();
        document.getElementById('profileCharStatus').innerHTML = charStatusBadge(char_status);
        const saved = document.getElementById('statusSaved');
        saved.style.display = 'inline';
        setTimeout(() => saved.style.display = 'none', 2000);
    }
}

function toggleEditForm() {
    const f = document.getElementById('profileEditForm');
    f.style.display = f.style.display === 'none' ? 'block' : 'none';
    document.getElementById('pedit_error').style.display = 'none';
    document.getElementById('pedit_success').style.display = 'none';
}

async function submitProfileEdit() {
    const character_name = document.getElementById('pe_charname').value.trim();
    const about = document.getElementById('pe_about').value.trim();
    const errEl = document.getElementById('pedit_error');
    const sucEl = document.getElementById('pedit_success');
    errEl.style.display = 'none'; sucEl.style.display = 'none';
    if (isStaff(currentUser)) {
        const res = await fetch('/api/auth/profile', { method: 'PUT',
            headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
            body: JSON.stringify({ character_name, about }) });
        if (!res.ok) { const d = await res.json(); errEl.textContent = d.error; errEl.style.display = 'block'; return; }
        currentUser.character_name = character_name;
        currentUser.about = about;
        renderUserProfile();
        sucEl.textContent = '✓ Профиль обновлён.'; sucEl.style.display = 'block';
        document.getElementById('profileEditForm').style.display = 'block';
    } else {
        const res = await fetch('/api/profile-edits', { method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
            body: JSON.stringify({ character_name, about }) });
        if (!res.ok) { const d = await res.json(); errEl.textContent = d.error; errEl.style.display = 'block'; return; }
        sucEl.textContent = '✓ Запрос отправлен на рассмотрение администрации.'; sucEl.style.display = 'block';
    }
}

/* ===== PHOTO UPLOAD ===== */
async function uploadPhoto(input) {
    const file = input.files[0];
    if (!file) return;
    const status = document.getElementById('uploadStatus');
    status.style.display = 'inline'; status.textContent = 'Загрузка...';
    const formData = new FormData();
    formData.append('image', file);
    try {
        const res = await fetch('/api/upload', {
            method: 'POST',
            headers: { Authorization: 'Bearer ' + getToken() },
            body: formData
        });
        const data = await res.json();
        if (data.url) {
            const ta = document.getElementById('msg_content');
            ta.value += (ta.value ? '\\n' : '') + data.url;
            status.textContent = '✓ Загружено';
            setTimeout(() => status.style.display = 'none', 2000);
        } else {
            status.textContent = data.error || 'Ошибка';
        }
    } catch (e) {
        status.textContent = 'Ошибка загрузки';
    }
    input.value = '';
}

/* ===== FORUM BOARDS ===== */
const BOARD_IMAGES = {
    'obshchy': 'https://picsum.photos/seed/hallway55/400/180',
    'ustav': 'https://picsum.photos/seed/books77/400/180',
    'lichnoe': 'https://picsum.photos/seed/portrait33/400/180',
    'lokatsii': 'https://picsum.photos/seed/corridor11/400/180',
    'socseti': 'https://picsum.photos/seed/radio22/400/180',
    'podval': 'https://picsum.photos/seed/cave88/400/180',
};

let cachedBoards = [];

async function loadBoards() {
    const res = await fetch('/api/boards');
    cachedBoards = await res.json();
    const senior = isSeniorStaff(currentUser);
    document.getElementById('forumNewThreadBtn').style.display = senior ? 'block' : 'none';
    if (senior) {
        const sel = document.getElementById('fn_board');
        sel.innerHTML = cachedBoards.map(b => \`<option value="\${b.id}">\${escapeHtml(b.title)}</option>\`).join('');
    }
    document.getElementById('boardGrid').innerHTML = cachedBoards.map(b => \`
        <div class="board-card" onclick="openBoard(\${b.id},'\${escapeHtml(b.title)}','\${escapeHtml(b.description)}')">
            <img class="board-card-img" src="\${BOARD_IMAGES[b.slug]||'https://picsum.photos/seed/'+b.slug+'/400/180'}" alt="" loading="lazy"/>
            <div class="board-card-overlay">
                <h3>\${escapeHtml(b.title)}</h3>
                <p>\${escapeHtml(b.description)}</p>
                <div class="thread-count">▸ Тем: \${b.thread_count}</div>
            </div>
        </div>\`).join('');
}

function toggleForumNewThread() {
    const f = document.getElementById('forumNewThreadForm');
    f.style.display = f.style.display === 'none' ? 'block' : 'none';
    if (f.style.display === 'block') f.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

async function submitThreadFromForum() {
    const boardId = document.getElementById('fn_board').value;
    const title = document.getElementById('fn_title').value.trim();
    const content = document.getElementById('fn_content').value.trim();
    const cover_image = document.getElementById('fn_cover').value.trim();
    const err = document.getElementById('fn_error');
    err.style.display = 'none';
    if (!title || !content) { err.textContent = 'Заполните заголовок и текст'; err.style.display = 'block'; return; }
    const res = await fetch(\`/api/boards/\${boardId}/threads\`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
        body: JSON.stringify({ title, content, cover_image }) });
    const data = await res.json();
    if (!res.ok) { err.textContent = data.error; err.style.display = 'block'; return; }
    ['fn_title','fn_content','fn_cover'].forEach(id => document.getElementById(id).value = '');
    document.getElementById('fn_cover_preview').style.display = 'none';
    document.getElementById('forumNewThreadForm').style.display = 'none';
    const board = cachedBoards.find(b => b.id == boardId);
    openBoard(boardId, board ? board.title : '', board ? board.description : '');
    openThread(data.id, title);
}

async function openBoard(id, title, desc) {
    currentBoardId = id; currentBoardTitle = title;
    document.getElementById('breadBoard').textContent = title;
    document.getElementById('breadBoard2').textContent = title;
    document.getElementById('boardTitle').textContent = title;
    document.getElementById('boardDesc').textContent = desc;
    document.getElementById('newThreadForm').style.display = 'none';
    document.getElementById('editThreadForm').style.display = 'none';
    document.getElementById('newThreadBtn').style.display = isSeniorStaff(currentUser) ? 'block' : 'none';
    await loadThreads();
    showView('threads');
}

async function loadThreads() {
    const res = await fetch(\`/api/boards/\${currentBoardId}/threads\`);
    const threads = await res.json();
    const list = document.getElementById('threadList');
    const staff = isStaff(currentUser);
    const senior = isSeniorStaff(currentUser);
    if (!threads.length) { list.innerHTML = '<p class="empty-state">В этом разделе пока нет тем.</p>'; return; }
    list.innerHTML = threads.map(t => \`
        <div class="thread-item">
            \${t.cover_image ? \`<div class="thread-cover" onclick="openThread(\${t.id},'\${escapeHtml(t.title)}')"><img src="\${escapeHtml(t.cover_image)}" alt="" loading="lazy" /></div>\` : ''}
            <div style="flex:1;cursor:pointer;" onclick="openThread(\${t.id},'\${escapeHtml(t.title)}')">
                <div class="thread-title">\${escapeHtml(t.title)}</div>
                <div class="thread-meta">Автор: \${escapeHtml(t.author)} · Ответов: \${t.reply_count} · \${formatDate(t.created_at)}</div>
            </div>
            <div style="display:flex;gap:6px;flex-shrink:0;">
                \${senior ? \`<button class="btn-small" style="font-size:0.68em;" onclick="editThread(\${t.id},'\${escapeHtml(t.title)}','\${escapeHtml(t.cover_image||'')}')">✏ Ред.</button>\` : ''}
                \${staff ? \`<button class="btn-danger" style="font-size:0.7em;padding:3px 8px;" onclick="deleteThread(\${t.id})">🗑</button>\` : ''}
            </div>
        </div>\`).join('');
}

async function deleteThread(id) {
    if (!confirm('Удалить тему вместе со всеми сообщениями? Это действие необратимо.')) return;
    await fetch(\`/api/threads/\${id}\`, { method: 'DELETE', headers: { Authorization: 'Bearer ' + getToken() } });
    await loadThreads();
}

function showNewThread() {
    const f = document.getElementById('newThreadForm');
    document.getElementById('editThreadForm').style.display = 'none';
    f.style.display = f.style.display === 'none' ? 'block' : 'none';
}

async function uploadCover(input, targetId) {
    const file = input.files[0];
    if (!file) return;
    const formData = new FormData();
    formData.append('image', file);
    const res = await fetch('/api/upload', {
        method: 'POST', headers: { Authorization: 'Bearer ' + getToken() }, body: formData
    });
    const data = await res.json();
    if (data.url) {
        document.getElementById(targetId).value = data.url;
        const prefix = targetId.replace('_cover', '');
        const prev = document.getElementById(prefix + '_cover_preview');
        const img = document.getElementById(prefix + '_cover_img');
        if (prev && img) { img.src = data.url; prev.style.display = 'block'; }
    }
    input.value = '';
}

function editThread(id, title, coverImage) {
    document.getElementById('newThreadForm').style.display = 'none';
    document.getElementById('et_id').value = id;
    document.getElementById('et_title').value = title;
    document.getElementById('et_cover').value = coverImage;
    const prev = document.getElementById('et_cover_preview');
    const img = document.getElementById('et_cover_img');
    if (coverImage && prev && img) { img.src = coverImage; prev.style.display = 'block'; }
    else if (prev) prev.style.display = 'none';
    const f = document.getElementById('editThreadForm');
    f.style.display = 'block';
    f.scrollIntoView({ behavior: 'smooth', block: 'center' });
}

async function submitThreadEdit() {
    const id = document.getElementById('et_id').value;
    const title = document.getElementById('et_title').value.trim();
    const cover_image = document.getElementById('et_cover').value.trim();
    const err = document.getElementById('et_error');
    err.style.display = 'none';
    if (!title) { err.textContent = 'Введите заголовок темы'; err.style.display = 'block'; return; }
    const res = await fetch(\`/api/threads/\${id}\`, {
        method: 'PUT', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
        body: JSON.stringify({ title, cover_image }) });
    const data = await res.json();
    if (!res.ok) { err.textContent = data.error; err.style.display = 'block'; return; }
    document.getElementById('editThreadForm').style.display = 'none';
    await loadThreads();
}

async function submitThread() {
    const title = document.getElementById('nt_title').value.trim();
    const content = document.getElementById('nt_content').value.trim();
    const cover_image = document.getElementById('nt_cover').value.trim();
    const err = document.getElementById('nt_error');
    err.style.display = 'none';
    if (!title || !content) { err.textContent = 'Заполните заголовок и текст'; err.style.display = 'block'; return; }
    const res = await fetch(\`/api/boards/\${currentBoardId}/threads\`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
        body: JSON.stringify({ title, content, cover_image }) });
    const data = await res.json();
    if (!res.ok) { err.textContent = data.error; err.style.display = 'block'; return; }
    ['nt_title','nt_content','nt_cover'].forEach(id => document.getElementById(id).value = '');
    document.getElementById('nt_cover_preview').style.display = 'none';
    document.getElementById('newThreadForm').style.display = 'none';
    openThread(data.id, title);
}

/* ===== MESSAGES ===== */
async function openThread(id, title) {
    currentThreadId = id;
    document.getElementById('threadTitle').textContent = title;
    document.getElementById('breadThread').textContent = title;
    await loadMessages();
    showView('messages');
}

async function loadMessages() {
    const res = await fetch(\`/api/threads/\${currentThreadId}/messages\`);
    const msgs = await res.json();
    const list = document.getElementById('messageList');
    const staff = isStaff(currentUser);
    if (!msgs.length) { list.innerHTML = '<p class="empty-state">Сообщений нет.</p>'; return; }
    list.innerHTML = msgs.map((m, i) => \`
        <div class="message-item" id="msg_\${m.id}">
            <div class="message-header">
                <span class="message-num">#\${i+1}</span>
                <span class="message-author">\${escapeHtml(m.author)}</span>
                \${m.author_rank ? rankBadge(m.author_rank) : ''}
                <span class="message-time">\${formatDate(m.created_at)}</span>
                \${staff ? \`<button class="btn-danger" style="font-size:0.65em;padding:2px 7px;margin-left:auto;" onclick="deleteMessage(\${m.id})">🗑</button>\` : ''}
            </div>
            <div class="message-content">\${renderContent(m.content)}</div>
        </div>\`).join('');
}

async function deleteMessage(id) {
    if (!confirm('Удалить сообщение?')) return;
    await fetch(\`/api/messages/\${id}\`, { method: 'DELETE', headers: { Authorization: 'Bearer ' + getToken() } });
    await loadMessages();
}

async function submitMessage() {
    const content = document.getElementById('msg_content').value.trim();
    if (!content) { alert('Сообщение не может быть пустым'); return; }
    const res = await fetch(\`/api/threads/\${currentThreadId}/messages\`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
        body: JSON.stringify({ content }) });
    if (!res.ok) { const d = await res.json(); alert(d.error); return; }
    document.getElementById('msg_content').value = '';
    await loadMessages();
    window.scrollTo(0, document.body.scrollHeight);
}

function backToBoard() { loadThreads(); showView('threads'); }

/* ===== PROFILES ===== */
async function loadProfiles() {
    // Show add form only for staff
    document.getElementById('profileAddForm').style.display = isStaff(currentUser) ? 'block' : 'none';
    const res = await fetch('/api/profiles');
    allProfiles = await res.json();
    renderProfiles(allProfiles);
}
function filterProfiles() {
    const q = document.getElementById('profileSearch').value.toLowerCase();
    renderProfiles(q ? allProfiles.filter(p => p.name.toLowerCase().includes(q)) : allProfiles);
}
function badgeClass(s) {
    if (s==='Отчислен') return 'badge expelled';
    if (s==='Пропал') return 'badge missing';
    return 'badge active';
}
function renderProfiles(list) {
    const staff = isStaff(currentUser);
    document.getElementById('profileCount').textContent = 'Записей: ' + list.length;
    if (!list.length) { document.getElementById('profileList').innerHTML = '<p class="empty-state">Дел не найдено.</p>'; return; }
    document.getElementById('profileList').innerHTML = list.map(p => \`
        <div class="profile-card">
            \${staff ? \`<button class="delete-btn" onclick="deleteProfile(\${p.id})">✕</button>\` : ''}
            <h3>№\${p.id} — \${escapeHtml(p.name)}</h3>
            <div class="meta">
                \${p.age ? 'Возраст: <b>'+escapeHtml(p.age)+'</b> &nbsp;' : ''}
                \${p.room ? 'Комната: <b>'+escapeHtml(p.room)+'</b> &nbsp;' : ''}
                <span class="\${badgeClass(p.status)}">\${escapeHtml(p.status)}</span>
            </div>
            \${p.notes ? '<div class="notes-text">'+escapeHtml(p.notes)+'</div>' : ''}
        </div>\`).join('');
}
async function submitProfile() {
    const name = document.getElementById('p_name').value.trim();
    if (!name) { alert('Введите имя'); return; }
    await fetch('/api/profiles', { method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + getToken() },
        body: JSON.stringify({ name, age: document.getElementById('p_age').value.trim(),
            room: document.getElementById('p_room').value.trim(),
            status: document.getElementById('p_status').value,
            notes: document.getElementById('p_notes').value.trim() }) });
    ['p_name','p_age','p_room','p_notes'].forEach(id => document.getElementById(id).value = '');
    await loadProfiles();
}
async function deleteProfile(id) {
    if (!confirm('Удалить?')) return;
    await fetch('/api/profiles/'+id, { method: 'DELETE', headers: { Authorization: 'Bearer ' + getToken() } });
    await loadProfiles();
}

/* ===== APPLY ===== */
async function submitApplication() {
    const name = document.getElementById('ap_name').value.trim();
    const reason = document.getElementById('ap_reason').value.trim();
    if (!name||!reason) { alert('Заполните обязательные поля'); return; }
    const res = await fetch('/api/apply', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, age: document.getElementById('ap_age').value.trim(),
            about: document.getElementById('ap_about').value.trim(), reason }) });
    if (res.ok) {
        ['ap_name','ap_age','ap_about','ap_reason'].forEach(id => document.getElementById(id).value = '');
        const box = document.getElementById('applySuccess');
        box.style.display = 'block';
        setTimeout(() => box.style.display = 'none', 5000);
    }
}

/* ===== ADMIN PANEL ===== */
const RANKS_LIST = ['Владелец','РП','Глав Админ','Старший Админ','Саппорт','Младший Админ','Участник'];

function switchAdminTab(tab) {
    const tabs = ['pending','users','edits'];
    document.querySelectorAll('.admin-tab').forEach((t,i) => t.classList.toggle('active', tabs[i]===tab));
    document.querySelectorAll('.admin-tab-content').forEach(c => c.classList.remove('active'));
    document.getElementById('atab-'+tab).classList.add('active');
    if (tab==='pending') loadPending();
    else if (tab==='users') loadUsers();
    else loadProfileEdits();
}

async function loadAdminPanel() {
    await loadPending();
}

async function loadPending() {
    const res = await fetch('/api/admin/pending', { headers: { Authorization: 'Bearer '+getToken() } });
    if (!res.ok) { document.getElementById('pendingList').innerHTML = '<p class="empty-state">Нет доступа.</p>'; return; }
    const users = await res.json();
    const el = document.getElementById('pendingList');
    if (!users.length) { el.innerHTML = '<p class="empty-state">Нет ожидающих заявок.</p>'; return; }
    const rankOpts = RANKS_LIST.map(r => \`<option>\${r}</option>\`).join('');
    el.innerHTML = users.map(u => \`
        <div class="pending-card">
            <h4>АНКЕТА #\${u.id} — \${escapeHtml(u.username)}</h4>
            <div class="pending-field">Персонаж: <span>\${escapeHtml(u.character_name)||'—'}</span></div>
            <div class="pending-field">О себе: <span>\${escapeHtml(u.about)||'—'}</span></div>
            <div class="pending-field">Откуда: <span>\${escapeHtml(u.how_found)||'—'}</span></div>
            <div class="pending-field">Подано: <span>\${formatDate(u.created_at)}</span></div>
            <div style="display:flex;gap:8px;margin-top:10px;align-items:center;flex-wrap:wrap;">
                <label style="font-size:0.76em;letter-spacing:1px;">Ранг:</label>
                <select class="rank-select" id="approve_rank_\${u.id}">\${rankOpts}</select>
                <button class="btn-success" onclick="approveUserWithRank(\${u.id})">✓ Одобрить</button>
                <button class="btn-danger" onclick="rejectUser(\${u.id})">✕ Отклонить</button>
            </div>
        </div>\`).join('');
    users.forEach(u => {
        const sel = document.getElementById('approve_rank_' + u.id);
        if (sel) sel.value = 'Участник';
    });
}

async function loadUsers() {
    const res = await fetch('/api/admin/users', { headers: { Authorization: 'Bearer '+getToken() } });
    const users = await res.json();
    const isOwner = currentUser && currentUser.rank === 'Владелец';
    const staff = isStaff(currentUser);
    const rankOpts = RANKS_LIST.map(r => \`<option>\${r}</option>\`).join('');
    document.getElementById('userList').innerHTML = users.map(u => \`
        <div class="user-row">
            <div class="user-info">
                <div class="user-name">\${escapeHtml(u.username)} \${rankBadge(u.rank)} \${u.char_status ? charStatusBadge(u.char_status) : ''}</div>
                <div class="user-meta">Статус: \${u.status} · Зарегистрирован: \${formatDate(u.created_at)}</div>
                \${u.character_name ? '<div class="user-about">Персонаж: '+escapeHtml(u.character_name)+'</div>' : ''}
            </div>
            <div class="user-actions">
                \${u.status==='pending' ? \`<button class="btn-success btn-small" onclick="approveUserWithRankSimple(\${u.id})">Одобрить</button><button class="btn-danger btn-small" onclick="rejectUser(\${u.id})">Откл.</button>\` : ''}
                \${isOwner && u.id != 1 ? \`<select class="rank-select" id="rank_\${u.id}">\${rankOpts}</select><button class="btn-small" onclick="setRank(\${u.id})">Ранг</button>\` : ''}
                \${staff && u.id != 1 ? \`<button class="btn-danger btn-small" onclick="deleteUser(\${u.id},'\${escapeHtml(u.username)}')">🗑 Удалить</button>\` : ''}
            </div>
        </div>\`).join('');
    users.forEach(u => {
        const sel = document.getElementById('rank_'+u.id);
        if (sel) sel.value = u.rank;
    });
}

async function deleteUser(id, username) {
    if (!confirm('Удалить аккаунт «' + username + '»? Все сессии будут закрыты. Действие необратимо.')) return;
    const res = await fetch('/api/admin/users/' + id, {
        method: 'DELETE', headers: { Authorization: 'Bearer ' + getToken() }
    });
    if (res.ok) loadUsers();
    else { const d = await res.json(); alert(d.error); }
}

async function approveUserWithRank(id) {
    const sel = document.getElementById('approve_rank_' + id);
    const rank = sel ? sel.value : 'Участник';
    await fetch(\`/api/admin/users/\${id}/approve\`, { method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer '+getToken() },
        body: JSON.stringify({ rank }) });
    loadPending(); loadUsers();
}
async function approveUserWithRankSimple(id) {
    await fetch(\`/api/admin/users/\${id}/approve\`, { method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer '+getToken() },
        body: JSON.stringify({ rank: 'Участник' }) });
    loadPending(); loadUsers();
}
async function rejectUser(id) {
    await fetch(\`/api/admin/users/\${id}/reject\`, { method: 'POST', headers: { Authorization: 'Bearer '+getToken() } });
    loadPending(); loadUsers();
}
async function setRank(id) {
    const rank = document.getElementById('rank_'+id).value;
    const res = await fetch(\`/api/admin/users/\${id}/rank\`, { method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: 'Bearer '+getToken() },
        body: JSON.stringify({ rank }) });
    if (res.ok) loadUsers();
    else { const d = await res.json(); alert(d.error); }
}

async function loadProfileEdits() {
    const res = await fetch('/api/admin/profile-edits', { headers: { Authorization: 'Bearer '+getToken() } });
    if (!res.ok) { document.getElementById('editsList').innerHTML = '<p class="empty-state">Нет доступа.</p>'; return; }
    const edits = await res.json();
    const el = document.getElementById('editsList');
    if (!edits.length) { el.innerHTML = '<p class="empty-state">Нет ожидающих правок.</p>'; return; }
    el.innerHTML = edits.map(e => \`
        <div class="pending-card">
            <h4>ПРАВКА ПРОФИЛЯ — \${escapeHtml(e.username)}</h4>
            <div class="pending-field">Имя персонажа: <span>\${escapeHtml(e.character_name)||'—'}</span></div>
            <div class="pending-field" style="white-space:pre-wrap;">О себе: <span>\${escapeHtml(e.about)||'—'}</span></div>
            <div class="pending-field">Подано: <span>\${formatDate(e.created_at)}</span></div>
            <div style="display:flex;gap:8px;margin-top:10px;">
                <button class="btn-success" onclick="approveProfileEdit(\${e.id})">✓ Принять</button>
                <button class="btn-danger" onclick="rejectProfileEdit(\${e.id})">✕ Отклонить</button>
            </div>
        </div>\`).join('');
}
async function approveProfileEdit(id) {
    await fetch(\`/api/admin/profile-edits/\${id}/approve\`, { method: 'POST', headers: { Authorization: 'Bearer '+getToken() } });
    loadProfileEdits();
}
async function rejectProfileEdit(id) {
    await fetch(\`/api/admin/profile-edits/\${id}/reject\`, { method: 'POST', headers: { Authorization: 'Bearer '+getToken() } });
    loadProfileEdits();
}

function formatDate(s) {
    if (!s) return '';
    const d = new Date(s);
    return d.toLocaleDateString('ru-RU') + ' ' + d.toLocaleTimeString('ru-RU', { hour:'2-digit', minute:'2-digit' });
}

checkAuth().then(() => {
    if (currentUser) showView('forum');
});

function showRegModal() {
    document.getElementById('regSuccessModal').style.display = 'flex';
}
function closeRegModal() {
    document.getElementById('regSuccessModal').style.display = 'none';
}
</script>

<!-- REGISTRATION SUCCESS MODAL -->
<div id="regSuccessModal" style="display:none;" class="reg-modal-overlay" onclick="if(event.target===this)closeRegModal()">
    <div class="reg-modal-box">
        <img src="/assets/navalny_zelenka.jpg" alt="" class="reg-modal-img" onerror="this.style.display='none'" />
        <div class="reg-modal-title">Заявка отправлена!</div>
        <div class="reg-modal-sub">Ожидайте рассмотрения администрацией.<br>Результат придёт при следующем входе.</div>
        <div class="reg-modal-disclaimer">
            Алексей Навальный признан иностранным агентом на&nbsp;территории Российской Федерации.
            Настоящий материал произведён и&nbsp;распространён лицом, признанным иностранным агентом
            в&nbsp;соответствии со&nbsp;ст.&nbsp;2.1 Федерального закона от&nbsp;28.12.2012 №&nbsp;121-ФЗ.
        </div>
        <button class="reg-modal-close" onclick="closeRegModal()">Закрыть</button>
    </div>
</div>
</body>
</html>`);
});

app.listen(5000, '0.0.0.0');
