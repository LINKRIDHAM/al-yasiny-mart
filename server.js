const express = require('express');
const fs = require('fs');
const path = require('path');
const os = require('os');
const bcrypt = require('bcrypt');
const crypto = require('crypto');

const app = express();
const port = 3000;

let isProcessing = false;

// ========================
// PATH FILE
// ========================

const pathSaldo = './saldo.json';
const pathHistory = './history.json';
const pathUsers = './users.json';

// ========================
// MIDDLEWARE
// ========================


app.use(express.json());

app.use((req, res, next) => {

    res.setHeader(
        'Cache-Control',
        'no-store'
    );

    next();
});

// ========================
// STATIC FILE
// ========================

app.use(express.static(
    path.join(__dirname, 'public'),
    {
        extensions: ['html']
    }
));

// ========================
// HELPER
// ========================

const bacaSaldo = () => {

    if (!fs.existsSync(pathSaldo)) {

        fs.writeFileSync(
            pathSaldo,
            JSON.stringify({
                digital: 0,
                edc: 0,
                cash: 0
            }, null, 2)
        );
    }

    return JSON.parse(
        fs.readFileSync(pathSaldo)
    );
};

const simpanSaldo = (data) => {

    fs.writeFileSync(
        pathSaldo,
        JSON.stringify(data, null, 2)
    );
};

const bacaHistory = () => {

    try {

        if (!fs.existsSync(pathHistory)) {
            return [];
        }

        return JSON.parse(
            fs.readFileSync(pathHistory)
        );

    } catch (e) {

        return [];
    }
};

const simpanHistory = (data) => {

    fs.writeFileSync(
        pathHistory,
        JSON.stringify(data, null, 2)
    );
};

// ========================
// USER HELPER
// ========================

const bacaUsers = () => {

    try {

        // kalau file belum ada, buat kosong
        if (!fs.existsSync(pathUsers)) {
            fs.writeFileSync(
                pathUsers,
                JSON.stringify([], null, 2)
            );
        }

        const data = fs.readFileSync(pathUsers, 'utf-8');

        return JSON.parse(data);

    } catch (err) {
        console.log('Error baca users:', err);
        return [];
    }
};

const sessions = {};
const loginAttempts = {};
const SESSION_TIMEOUT = 1000 * 60 * 60 * 6; // 6 jam

const authMiddleware = (roles = []) => {

    return (req, res, next) => {

        const token = req.headers.authorization;

        if (!token) {

            return res.status(401).json({
                message: 'Unauthorized'
            });
        }

        const user = sessions[token];

        if (!user) {
            return res.status(401).json({ message: 'Session expired' });
        }

        // cek expired
        if (Date.now() - user.time > SESSION_TIMEOUT) {
            delete sessions[token];
            return res.status(401).json({ message: 'Session expired' });
        }

        // refresh waktu login (sliding session)
        user.time = Date.now();

        if (!user) {

            return res.status(401).json({
                message: 'Session expired'
            });
        }

        if (
            roles.length > 0 &&
            !roles.includes(user.role)
        ) {

            return res.status(403).json({
                message: 'Forbidden'
            });
        }

        req.user = user;

        next();
    };
};

const tambahHistory = (log) => {

    let history = bacaHistory();

    const sekarang = new Date().toLocaleString('id-ID', {
        timeZone: 'Asia/Jakarta',
        dateStyle: 'medium',
        timeStyle: 'short'
    });

    const dataBaru = {
        id: Date.now(),
        waktu: sekarang,
        status: 'aktif',
        ...log
    };

    history.unshift(dataBaru);

    simpanHistory(history.slice(0, 500));
};

// ========================
// LOGIN
// ========================

app.post('/api/login', async (req, res) => {
const ip = req.ip || req.connection.remoteAddress;
if (!loginAttempts[ip]) {
    loginAttempts[ip] = {
        count: 0,
        time: Date.now()
    };
}

// reset kalau sudah 10 menit
if (Date.now() - loginAttempts[ip].time > 10 * 60 * 1000) {
    loginAttempts[ip] = {
        count: 0,
        time: Date.now()
    };
}

// kalau sudah 5 kali salah
if (loginAttempts[ip].count >= 5) {
    return res.status(429).json({
        success: false,
        message: 'Terlalu banyak percobaan login. Coba lagi 10 menit.'
    });
}

    const {
        username,
        password
    } = req.body;

    const users = bacaUsers();

    const user = users.find(u =>
        u.username === username
);
    
    if (!user) {
        loginAttempts[ip].count++;
        loginAttempts[ip].time = Date.now();
    
        return res.status(401).json({
            success: false,
            message: 'Username atau password salah'
        });
    }
    
    const cocok = await bcrypt.compare(
        password,
        user.password
    );
    
    if (!cocok) {
        loginAttempts[ip].count++;
        loginAttempts[ip].time = Date.now();
    
        return res.status(401).json({
            success: false,
            message: 'Username atau password salah'
        });
    }

    const token = crypto.randomUUID();

    sessions[token] = {
        username: user.username,
        role: user.role,
        time: Date.now()
    };
    
    // reset brute force counter
    loginAttempts[ip] = {
        count: 0,
        time: Date.now()
    };
    
    res.json({
        success: true,
        token,
        role: user.role,
        username: user.username
    });
});


// ========================
// TAMBAH USER
// ========================

app.post('/api/tambah-user', authMiddleware(['owner']), async (req, res) => {

    try {

        const {
            username,
            password,
            role
        } = req.body;
        if (password.length < 4) {
            return res.status(400).json({
                success: false,
                message: 'Password terlalu pendek'
            });
        }

        // 2. validasi role
        if (!['owner', 'karyawan'].includes(role)) {
            return res.status(400).json({
                success: false,
                message: 'Role tidak valid'
            });
        }

        if (
            !username ||
            !password ||
            !role
        ) {

            return res.status(400).json({
                success: false,
                message: 'Data tidak lengkap'
            });
        }

        let users = bacaUsers();

        // cek username sudah ada atau belum
        const userAda = users.find(u =>
            u.username === username
        );

        if (userAda) {

            return res.status(400).json({
                success: false,
                message: 'Username sudah digunakan'
            });
        }

        // hash password
        const hashedPassword =
            await bcrypt.hash(password, 10);

        // simpan user baru
        users.push({
            username,
            password: hashedPassword,
            role
        });

        fs.writeFileSync(
            pathUsers,
            JSON.stringify(users, null, 2)
        );

        tambahHistory({

            tipe: 'Tambah User',

            layanan: 'Management User',

            nominal: 0,

            admin: 0,

            sumber: '-',

            tujuan: username,

            keterangan:
                `User ${username} ditambahkan`
        });

        res.json({
            success: true,
            message: 'User berhasil ditambahkan'
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});

// ========================
// LIST USER (OWNER)
// ========================

app.get('/api/users', authMiddleware(['owner']), (req, res) => {

    try {

        let users = bacaUsers();

        // jangan kirim password ke frontend
        const safeUsers = users.map(u => ({
            username: u.username,
            role: u.role
        }));

        res.json({
            success: true,
            data: safeUsers
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});


// ========================
// HAPUS USER (OWNER)
// ========================

app.post('/api/hapus-user', authMiddleware(['owner']), (req, res) => {

    try {

        const { username } = req.body;

        let users = bacaUsers();

        const index = users.findIndex(u =>
            u.username === username
        );

        if (index === -1) {

            return res.status(404).json({
                success: false,
                message: 'User tidak ditemukan'
            });
        }

        // ❌ jangan boleh hapus diri sendiri
        if (username === req.user.username) {

            return res.status(400).json({
                success: false,
                message: 'Tidak bisa hapus akun sendiri'
            });
        }

        users.splice(index, 1);

        fs.writeFileSync(
            pathUsers,
            JSON.stringify(users, null, 2)
        );

        tambahHistory({

            tipe: 'Hapus User',

            layanan: 'Management User',

            nominal: 0,

            admin: 0,

            sumber: '-',

            tujuan: username,

            keterangan: `User ${username} dihapus`
        });

        res.json({
            success: true,
            message: 'User berhasil dihapus'
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            success: false,
            message: 'Server error'
        });
    }
});



// ========================
// API SERVER IP
// ========================

app.get('/api/server-ip', (req, res) => {

    const interfaces = os.networkInterfaces();

    let localIp = 'localhost';

    for (const name of Object.keys(interfaces)) {

        for (const net of interfaces[name]) {

            if (
                net.family === 'IPv4' &&
                !net.internal
            ) {
                localIp = net.address;
                break;
            }
        }
    }

    res.json({
        ip: localIp,
        url: `http://${localIp}:${port}`
    });
});

// ========================
// API SALDO
// ========================

app.get('/api/saldo', (req, res) => {

    res.json(
        bacaSaldo()
    );
});


app.post('/api/history/batal/:id', authMiddleware(), (req, res) => {

    try {

        const id = parseInt(req.params.id);

        let history = bacaHistory();
        let saldo = bacaSaldo();

        const index = history.findIndex(h => h.id === id);

        if (index === -1) {
            return res.status(404).json({
                message: 'Transaksi tidak ditemukan'
            });
        }

        const trx = history[index];

        if (trx.status === 'batal') {
            return res.status(400).json({
                message: 'Sudah dibatalkan'
            });
        }

        // ========================
        // KEMBALIKAN SALDO
        // ========================

        if (trx.tipe === 'TopUp') {

            saldo[trx.sumber] += trx.nominal;
            saldo.cash -= trx.nominal;

        } else if (trx.tipe === 'Tarik Tunai') {

            saldo.cash += trx.nominal;
            saldo[trx.tujuan] -= trx.nominal;

        } else if (trx.tipe === 'Mutasi') {

            saldo[trx.sumber] += (trx.nominal + (trx.admin || 0));
            saldo[trx.ke] -= trx.nominal;
        }

        // tandai batal
        history[index].status = 'batal';

        simpanSaldo(saldo);
        simpanHistory(history);

        res.json({
            success: true
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            message: 'Server error'
        });
    }
});


// ========================
// API HISTORY
// ========================

app.get('/api/history', authMiddleware(), (req, res) => {

    res.json(
        bacaHistory()
    );
});

// ========================
// API TRANSAKSI TOPUP
// ========================

app.post('/api/transaksi', authMiddleware(), (req, res) => {

    if (isProcessing) {

        return res.status(429).json({
            success: false,
            message: 'Sedang ada transaksi'
        });
    }

    isProcessing = true;

    try {

        const {
            sumber,
            nominal,
            masukKeCash,
            layanan,
            nomor
        } = req.body;

        let saldo = bacaSaldo();

        const n_modal = parseInt(nominal);
        const n_cash = parseInt(masukKeCash);

        if (
            isNaN(n_modal) ||
            isNaN(n_cash) ||
            n_modal <= 0 ||
            n_cash <= 0
        ) {

            return res.status(400).json({
                success: false,
                message: 'Nominal tidak valid'
            });
        }

        if (saldo[sumber] === undefined){

            return res.status(400).json({
                success: false,
                message: 'Sumber saldo tidak ditemukan'
            });
        }

        if (saldo[sumber] < n_modal) {

            return res.status(400).json({
                success: false,
                message: 'Saldo tidak cukup'
            });
        }

        saldo[sumber] -= n_modal;

        saldo.cash += n_cash;

        simpanSaldo(saldo);

        tambahHistory({

            tipe: 'TopUp',

            layanan: layanan || 'TopUp',

            nominal: n_modal,

            admin: n_cash - n_modal,

            sumber,

            tujuan: 'cash',

            keterangan: nomor || '-'
        });

        res.json({
            success: true
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            success: false,
            message: 'Terjadi kesalahan server'
        });

    } finally {

        isProcessing = false;
    }
});

// ========================
// API MUTASI
// ========================

app.post('/api/mutasi', authMiddleware(['owner', 'karyawan']), (req, res) => {

    try {

        const {
            dari,
            ke,
            jumlah,
            admin
        } = req.body;

        let saldo = bacaSaldo();

        const nJumlah = parseInt(jumlah);
        const nAdmin = parseInt(admin) || 0;
        if (
            isNaN(nJumlah) ||
            nJumlah <= 0
        ) {
        
            return res.status(400).json({
                message: 'Jumlah tidak valid'
            });
        }

        if (
            saldo[dari] === undefined ||
            saldo[ke] === undefined
        ) {

            return res.status(400).json({
                message: 'Saldo tidak ditemukan'
            });
        }

        const totalPotong = nJumlah + nAdmin;

        if (saldo[dari] < totalPotong) {

            return res.status(400).json({
                message: 'Saldo tidak cukup'
            });
        }

        saldo[dari] -= totalPotong;

        saldo[ke] += nJumlah;

        simpanSaldo(saldo);

        tambahHistory({

            tipe: 'Mutasi',

            layanan: 'Mutasi Saldo',

            nominal: nJumlah,

            admin: nAdmin,

            sumber: dari,

            ke: ke,

            keterangan:
                `${dari.toUpperCase()} ➔ ${ke.toUpperCase()}`
        });

        res.json({
            success: true
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            message: 'Server error'
        });
    }
});

// ========================
// API TARIK TUNAI
// ========================

app.post('/api/tarik-tunai', authMiddleware(['owner', 'karyawan']), (req, res) => {

    try {

        const {
            sumber,
            nominal,
            admin,
            jenis
        } = req.body;

        let saldo = bacaSaldo();

        const nNominal = parseInt(nominal);
        const nAdmin = parseInt(admin) || 0;
        if (
            isNaN(nNominal) ||
            nNominal <= 0
        ) {
        
            return res.status(400).json({
                message: 'Nominal tidak valid'
            });
        }

        if (
            saldo[sumber] === undefined
        ) {

            return res.status(400).json({
                message: 'Sumber saldo tidak ditemukan'
            });
        }

        if (saldo.cash < nNominal) {

            return res.status(400).json({
                message: 'Saldo cash tidak cukup'
            });
        }

        let potongSaldo = 0;

        if (jenis === 'luar') {

            potongSaldo = nNominal;

            saldo.cash -= nNominal;

            saldo[sumber] += nNominal;

            saldo.cash += nAdmin;

        } else {

            potongSaldo = nNominal;

            saldo.cash -= nNominal;

            saldo[sumber] += (nNominal - nAdmin);

        }

        simpanSaldo(saldo);

        tambahHistory({

            tipe: 'Tarik Tunai',

            layanan: 'Tarik Tunai',

            nominal: nNominal,

            admin: nAdmin,

            sumber: 'cash',

            tujuan: sumber,

            keterangan:
                `Tarik Tunai ${jenis === 'luar' ? 'Potong Luar' : 'Potong Dalam'}`
        });

        res.json({
            success: true
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            message: 'Server error'
        });
    }
});

// ========================
// API EDIT SALDO (OWNER)
// ========================

app.post('/api/edit-saldo', authMiddleware(['owner']), (req, res) => {

    try {

        const {
            jenis,
            saldo
        } = req.body;

        let dataSaldo = bacaSaldo();

        // cek jenis saldo
        if (dataSaldo[jenis] === undefined) {

            return res.status(400).json({
                message: 'Jenis saldo tidak valid'
            });
        }

        // update saldo
        dataSaldo[jenis] = parseInt(saldo) || 0;

        simpanSaldo(dataSaldo);

        res.json({
            success: true
        });

    } catch (err) {

        console.log(err);

        res.status(500).json({
            message: 'Server error'
        });
    }
});

app.use((err, req, res, next) => {

    console.log(err);

    res.status(500).json({
        success: false,
        message: 'Server Error'
    });
});



// ========================
// SERVER
// ========================

app.listen(port, '0.0.0.0', () => {

    console.log(`
====================================
🚀 SERVER BERJALAN
====================================

Local:
http://localhost:${port}

====================================
    `);
});