const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const db = new sqlite3.Database('./forum.db');

function hashPwd(password, salt) {
    return crypto.createHmac('sha256', salt).update(password).digest('hex');
}

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE NOT NULL,
        email TEXT,
        password_hash TEXT NOT NULL,
        salt TEXT NOT NULL,
        rank TEXT DEFAULT 'Участник',
        status TEXT DEFAULT 'pending',
        char_status TEXT DEFAULT 'В игре',
        character_name TEXT,
        about TEXT,
        how_found TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS sessions (
        token TEXT PRIMARY KEY,
        user_id INTEGER NOT NULL,
        expires_at DATETIME NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS profiles (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        age TEXT, room TEXT, status TEXT, notes TEXT
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS forum_boards (
        id INTEGER PRIMARY KEY,
        slug TEXT UNIQUE NOT NULL,
        title TEXT NOT NULL,
        description TEXT,
        locked INTEGER DEFAULT 1
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS forum_threads (
        id INTEGER PRIMARY KEY,
        board_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        author TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(board_id) REFERENCES forum_boards(id)
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS forum_messages (
        id INTEGER PRIMARY KEY,
        thread_id INTEGER NOT NULL,
        author TEXT NOT NULL,
        author_rank TEXT,
        content TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(thread_id) REFERENCES forum_threads(id)
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS applications (
        id INTEGER PRIMARY KEY,
        name TEXT, age TEXT, about TEXT, reason TEXT,
        submitted_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS profile_edits (
        id INTEGER PRIMARY KEY,
        user_id INTEGER NOT NULL,
        character_name TEXT,
        about TEXT,
        status TEXT DEFAULT 'pending',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Migrate existing DBs (silently ignore if column exists)
    db.run(`ALTER TABLE users ADD COLUMN char_status TEXT DEFAULT 'В игре'`, () => {});
    db.run(`ALTER TABLE sessions ADD COLUMN expires_at DATETIME`, () => {});
    db.run(`ALTER TABLE forum_threads ADD COLUMN cover_image TEXT DEFAULT ''`, () => {});

    // Seed owner account
    const ownerSalt = 'gf_owner_skverna_salt_2024';
    const ownerHash = hashPwd('goldforum013', ownerSalt);
    db.run(`INSERT OR IGNORE INTO users (id, username, email, password_hash, salt, rank, status, char_status)
        VALUES (1, 'goldforum', 'goldforum', ?, ?, 'Владелец', 'approved', 'В игре')`,
        [ownerHash, ownerSalt]);

    // Boards
    const boards = [
        ['obshchy',  '📢 Общий чат',    'Разговоры обо всём подряд',                         1],
        ['ustav',    '📜 Устав',         'Правила и законы интерната',                         1],
        ['lichnoe',  '🗂 Личные дела',   'Досье на воспитанников и персонал',                  1],
        ['lokatsii', '🏚 Локации',       'Спальный корпус, библиотека, подвал и другие места', 1],
        ['socseti',  '📱 Соцсети',       'Архивы ВК, Телеграм, ТикТок и Инстаграм',           1],
        ['podval',   '🕯 Подвал',        'Тёмный угол. Сюда не всех пускают',                 1],
    ];
    const bStmt = db.prepare("INSERT OR IGNORE INTO forum_boards (slug,title,description,locked) VALUES (?,?,?,?)");
    for (const b of boards) bStmt.run(...b);
    bStmt.finalize();

    const seedT = (slug, tId, title, msgId, content) => {
        db.run(`INSERT OR IGNORE INTO forum_threads (id,board_id,title,author)
            SELECT ?,b.id,?,'Администрация' FROM forum_boards b WHERE b.slug=?`, [tId, title, slug]);
        db.run(`INSERT OR IGNORE INTO forum_messages (id,thread_id,author,author_rank,content) VALUES (?,?,'Администрация','Владелец',?)`,
            [msgId, tId, content]);
    };

    seedT('obshchy',  1, 'Общий чат', 1,
        'Добро пожаловать в общий чат интерната «Скверна». Здесь можно говорить обо всём. Соблюдайте устав.');
    seedT('ustav', 2, 'Устав и правила', 2,
        'УСТАВ ИНТЕРНАТА «СКВЕРНА»\n\n' +
        '1.1 — Соблюдение ФЗ «Об образовании».\n' +
        '1.2 — Запрет на распространение запрещённого контента.\n' +
        '1.3 — Конфиденциальность личных данных (152-ФЗ).\n' +
        '2.1 — Отбой строго в 22:00. Выход из корпуса запрещён.\n' +
        '2.2 — Посещение подвала без разрешения — карцер на 3 дня.\n' +
        '3.1 — Переписка с внешним миром только через директора.\n' +
        '3.2 — Нарушение устава влечёт дисциплинарное взыскание.');
    seedT('lichnoe', 3, 'Личные дела воспитанников', 3,
        'Данный раздел ведётся администрацией. Здесь хранятся досье воспитанников «Скверны».\nДоступ строго ограничен.');
    seedT('lokatsii', 4, 'Карта локаций', 4,
        'ЛОКАЦИИ ИНТЕРНАТА «СКВЕРНА»\n\n' +
        '🏠 Спальный корпус — три этажа, 24 комнаты. Свет гасится в 22:00.\n' +
        '📚 Библиотека — старый фонд. Доступ с 8:00 до 20:00.\n' +
        '🍽 Столовая — завтрак 7:30, обед 13:00, ужин 18:30.\n' +
        '🌲 Двор — прогулки разрешены до 21:00.\n' +
        '🕯 Подвал — вход по разрешению директора.');
    seedT('socseti', 5, 'ВКонтакте', 5,
        'Архив группы ВКонтакте интерната «Скверна».\nФотоальбомы, общие сборы, объявления.\nСсылка публикуется администрацией.');

    db.run(`INSERT OR IGNORE INTO forum_threads (id,board_id,title,author)
        SELECT 6,b.id,'Телеграм','Администрация' FROM forum_boards b WHERE b.slug='socseti'`);
    db.run(`INSERT OR IGNORE INTO forum_messages (id,thread_id,author,author_rank,content) VALUES (6,6,'Администрация','Владелец','Внутренние чаты «Скверны» в Телеграм.\nОфициальный канал и закрытые беседы групп.')`);

    db.run(`INSERT OR IGNORE INTO forum_threads (id,board_id,title,author)
        SELECT 7,b.id,'ТикТок','Администрация' FROM forum_boards b WHERE b.slug='socseti'`);
    db.run(`INSERT OR IGNORE INTO forum_messages (id,thread_id,author,author_rank,content) VALUES (7,7,'Администрация','Владелец','Скрытые видео из коридоров. Съёмки выходного дня.')`);

    db.run(`INSERT OR IGNORE INTO forum_threads (id,board_id,title,author)
        SELECT 8,b.id,'Инстаграм','Администрация' FROM forum_boards b WHERE b.slug='socseti'`);
    db.run(`INSERT OR IGNORE INTO forum_messages (id,thread_id,author,author_rank,content) VALUES (8,8,'Администрация','Владелец','Фотоотчёты. Официальные и неофициальные снимки.')`);

    seedT('podval', 9, 'Тёмный архив', 9,
        'Здесь хранится то, чего не должно существовать.\n\n[ФАЙЛ ЗАСЕКРЕЧЕН]\n[ДОСТУП ОГРАНИЧЕН]\n\n— Директор');
});

module.exports = { db, hashPwd };
