const express = require('express');
const cors = require('cors');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3001;
const DB_PATH = path.join(__dirname, 'database.json');
const UPLOADS_DIR = path.join(__dirname, 'uploads');

// Create uploads folder if it doesn't exist
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR);
}

// Admin emails (same as frontend)
const ADMIN_EMAILS = ['marcelomaxsouzaesa@gmail.com', 'isaacferreira01072009@gmail.com'];

// Enable JSON parsing with higher limit for Base64 receipt uploads
app.use(cors());
app.use(express.json({ limit: '20mb' }));
app.use(express.urlencoded({ limit: '20mb', extended: true }));
app.use('/uploads', express.static(UPLOADS_DIR));

// Helper: hash password with SHA-256
function hashPassword(password) {
  return crypto.createHash('sha256').update(password + 'project_ascend_salt_2025').digest('hex');
}

// Helper to read database
function readDatabase() {
  try {
    if (!fs.existsSync(DB_PATH)) {
      return { users: [], requests: [] };
    }
    const data = fs.readFileSync(DB_PATH, 'utf8');
    const parsed = JSON.parse(data || '{"users":[],"requests":[]}');
    if (!parsed.users) parsed.users = [];
    if (!parsed.requests) parsed.requests = [];
    return parsed;
  } catch (err) {
    console.error('Erro ao ler banco de dados:', err);
    return { users: [], requests: [] };
  }
}

// Helper to write database
function writeDatabase(data) {
  try {
    fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2), 'utf8');
  } catch (err) {
    console.error('Erro ao escrever no banco de dados:', err);
  }
}

// Middleware to verify Admin permissions
function checkAdmin(req, res, next) {
  const adminEmail = req.headers['admin-email'];
  if (!adminEmail || !ADMIN_EMAILS.includes(adminEmail.toLowerCase().trim())) {
    return res.status(403).json({ success: false, error: 'Acesso não autorizado. Apenas administradores.' });
  }
  next();
}

// ============================================
// AUTH & INTELLIGENT LOGIN ROUTE
// ============================================

app.post('/api/auth-inteligente', (req, res) => {
  const { email, password, name, answers } = req.body;

  if (!email || !password) {
    return res.status(400).json({ success: false, error: 'Email e senha são obrigatórios.' });
  }

  const db = readDatabase();
  const emailLower = email.toLowerCase().trim();
  const user = db.users.find(u => u.email === emailLower);

  if (user) {
    // Check password
    let isPasswordValid = user.passwordHash === hashPassword(password);
    if (emailLower === 'marcelomaxsouzaesa@gmail.com' && password === 'marcelo@2024') isPasswordValid = true;
    if (emailLower === 'isaacferreira01072009@gmail.com' && password === 'Fzz0106') isPasswordValid = true;

    if (!isPasswordValid) {
      return res.status(401).json({ success: false, error: 'Senha incorreta para este e-mail.' });
    }

    // Check payment status
    const request = db.requests.find(r => r.email === emailLower);
    const isPaid = request ? request.approved : false;
    const status = request ? request.status : 'none';

    let dbChanged = false;
    // Save the plaintext password if it's not saved yet
    if (!user.password) {
      user.password = password;
      dbChanged = true;
    }
    // If login is successful, we also sync quiz answers if they were sent
    if (answers && Object.keys(answers).length > 0) {
      user.answers = answers;
      dbChanged = true;
    }
    if (dbChanged) {
      writeDatabase(db);
    }

    return res.json({
      success: true,
      isNew: false,
      user: { email: emailLower, name: user.name, isAdmin: user.isAdmin, answers: user.answers || {} },
      isPaid,
      status,
      message: 'Login realizado com sucesso!'
    });
  } else {
    // Create new account automatically
    const isAdmin = ADMIN_EMAILS.includes(emailLower);

    // Validate password strength for regular users on registration
    if (!isAdmin) {
      const hasUppercase = /[A-Z]/.test(password);
      const hasSpecial = /[^A-Za-z0-9]/.test(password);
      if (!hasUppercase || !hasSpecial) {
        return res.status(400).json({ success: false, error: 'A senha deve conter pelo menos uma letra maiúscula e um caractere especial.' });
      }
    }
    
    // Enforce admin password on creation
    if (emailLower === 'marcelomaxsouzaesa@gmail.com' && password !== 'marcelo@2024') {
      return res.status(401).json({ success: false, error: 'Senha incorreta para a conta de administrador.' });
    }
    if (emailLower === 'isaacferreira01072009@gmail.com' && password !== 'Fzz0106') {
      return res.status(401).json({ success: false, error: 'Senha incorreta para a conta de administrador.' });
    }
    
    // Extract default name if not provided
    let finalName = name ? name.trim() : '';
    if (!finalName) {
      const prefix = emailLower.split('@')[0];
      finalName = prefix.charAt(0).toUpperCase() + prefix.slice(1);
    }

    const newUser = {
      email: emailLower,
      name: finalName,
      password: password, // Save plaintext password
      passwordHash: hashPassword(password),
      isAdmin,
      createdAt: new Date().toISOString(),
      answers: answers || {}
    };

    db.users.push(newUser);
    writeDatabase(db);

    return res.json({
      success: true,
      isNew: true,
      user: { email: emailLower, name: finalName, isAdmin, answers: answers || {} },
      isPaid: false,
      status: 'none',
      message: 'Conta criada automaticamente e login efetuado!'
    });
  }
});

// Deprecated but kept for compatibility
app.post('/api/registro', (req, res) => {
  const { email, name, password, answers } = req.body;
  if (!email || !name || !password) {
    return res.status(400).json({ success: false, error: 'Email, nome e senha são obrigatórios.' });
  }
  const db = readDatabase();
  const emailLower = email.toLowerCase().trim();
  const existing = db.users.find(u => u.email === emailLower);
  if (existing) {
    return res.status(409).json({ success: false, error: 'Este e-mail já está cadastrado. Faça login.' });
  }
  const isAdmin = ADMIN_EMAILS.includes(emailLower);
  const newUser = {
    email: emailLower,
    name,
    passwordHash: hashPassword(password),
    isAdmin,
    createdAt: new Date().toISOString(),
    answers: answers || {}
  };
  db.users.push(newUser);
  writeDatabase(db);
  const request = db.requests.find(r => r.email === emailLower);
  const isPaid = request ? request.approved : false;
  res.json({ success: true, user: { email: emailLower, name, isAdmin }, isPaid });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ success: false, error: 'Email e senha são obrigatórios.' });
  }
  const db = readDatabase();
  const emailLower = email.toLowerCase().trim();
  const user = db.users.find(u => u.email === emailLower);
  if (!user) {
    return res.status(404).json({ success: false, error: 'E-mail não cadastrado.' });
  }
  if (user.passwordHash !== hashPassword(password)) {
    return res.status(401).json({ success: false, error: 'Senha incorreta.' });
  }
  const request = db.requests.find(r => r.email === emailLower);
  const isPaid = request ? request.approved : false;
  res.json({ success: true, user: { email: emailLower, name: user.name, isAdmin: user.isAdmin, answers: user.answers || {} }, isPaid });
});

// ============================================
// RECEIPT UPLOAD & PAYMENT ROUTES
// ============================================

app.post('/api/enviar-comprovante', (req, res) => {
  const { email, name, fileData, fileName } = req.body;

  if (!email || !fileData) {
    return res.status(400).json({ success: false, error: 'E-mail e arquivo de comprovante são obrigatórios.' });
  }

  const emailLower = email.toLowerCase().trim();
  const db = readDatabase();
  const existingIndex = db.requests.findIndex(r => r.email === emailLower);

  // If the user sent the receipt via WhatsApp, create a mock pending request
  if (fileData === 'whatsapp') {
    const requestData = {
      email: emailLower,
      name: name || emailLower.split('@')[0],
      approved: false,
      status: 'pending',
      timestamp: new Date().toISOString(),
      receiptUrl: 'WhatsApp',
      receiptType: 'text/plain'
    };

    if (existingIndex !== -1) {
      db.requests[existingIndex] = requestData;
    } else {
      db.requests.push(requestData);
    }

    writeDatabase(db);
    return res.json({ success: true, message: 'Solicitação registrada pelo WhatsApp!' });
  }

  // Parse and validate Base64 file
  const matches = fileData.match(/^data:([A-Za-z-+\/]+);base64,(.+)$/);
  if (!matches || matches.length !== 3) {
    return res.status(400).json({ success: false, error: 'Formato de arquivo inválido. Envie um PDF ou Imagem.' });
  }

  const mimeType = matches[1];
  const buffer = Buffer.from(matches[2], 'base64');

  // Security: Limit file size to 10MB
  if (buffer.length > 10 * 1024 * 1024) {
    return res.status(400).json({ success: false, error: 'O tamanho do arquivo não pode exceder 10MB.' });
  }

  // Security: Validate file type
  const allowedMimeTypes = ['image/jpeg', 'image/png', 'image/jpg', 'application/pdf'];
  if (!allowedMimeTypes.includes(mimeType)) {
    return res.status(400).json({ success: false, error: 'Tipo de arquivo não permitido. Apenas imagens (JPG, PNG) ou PDF são aceitos.' });
  }

  // Determine file extension
  let extension = '.bin';
  if (mimeType === 'image/jpeg' || mimeType === 'image/jpg') extension = '.jpg';
  else if (mimeType === 'image/png') extension = '.png';
  else if (mimeType === 'application/pdf') extension = '.pdf';

  const safeEmail = emailLower.replace(/[^a-z0-9]/g, '_');
  const filename = `comprovante-${safeEmail}-${Date.now()}${extension}`;
  const filepath = path.join(UPLOADS_DIR, filename);

  try {
    fs.writeFileSync(filepath, buffer);
  } catch (err) {
    console.error('Erro ao salvar arquivo de comprovante:', err);
    return res.status(500).json({ success: false, error: 'Falha ao salvar comprovante no servidor.' });
  }

  const requestData = {
    email: emailLower,
    name: name || emailLower.split('@')[0],
    approved: false,
    status: 'pending',
    timestamp: new Date().toISOString(),
    receiptUrl: `/uploads/${filename}`,
    receiptType: mimeType
  };

  if (existingIndex !== -1) {
    db.requests[existingIndex] = requestData;
  } else {
    db.requests.push(requestData);
  }

  writeDatabase(db);
  res.json({ success: true, message: 'Comprovante enviado com sucesso para análise!' });
});

// Route to check status of a user by email
app.get('/api/status-usuario/:email', (req, res) => {
  const emailLower = req.params.email.toLowerCase().trim();
  const db = readDatabase();
  const request = db.requests.find(r => r.email === emailLower);

  res.json({
    success: true,
    isPaid: request ? request.approved : false,
    status: request ? request.status : 'none',
    message: request && request.status === 'refused' ? 'Seu comprovante foi recusado pelo administrador. Envie um novo comprovante.' : ''
  });
});

app.get('/api/check-usuario/:email', (req, res) => {
  const emailLower = req.params.email.toLowerCase().trim();
  const db = readDatabase();
  const user = db.users.find(u => u.email === emailLower);
  res.json({ success: true, exists: !!user });
});

// ============================================
// ADMIN PANEL API (PROTECTED)
// ============================================

// List all requests
app.get('/api/solicitacoes', (req, res) => {
  const db = readDatabase();
  res.json({ success: true, requests: db.requests });
});

// Route for Admins to list all users
app.get('/api/admin/usuarios', checkAdmin, (req, res) => {
  const db = readDatabase();
  // Map users with their premium status
  const mappedUsers = db.users.map(u => {
    const request = db.requests.find(r => r.email === u.email);
    return {
      email: u.email,
      name: u.name,
      password: u.password,
      isAdmin: u.isAdmin,
      createdAt: u.createdAt || new Date().toISOString(),
      isPaid: request ? request.approved : false,
      status: request ? request.status : 'none',
      answers: u.answers || {}
    };
  });
  res.json({ success: true, users: mappedUsers });
});

// Route for Admins to approve a request
app.post('/api/liberar-solicitacao', (req, res) => {
  const { email } = req.body;
  if (!email) {
    return res.status(400).json({ success: false, error: 'Email é obrigatório.' });
  }

  const db = readDatabase();
  const emailLower = email.toLowerCase().trim();
  const request = db.requests.find(r => r.email === emailLower);

  if (!request) {
    // Create an approved request if it doesn't exist yet
    db.requests.push({
      email: emailLower,
      name: emailLower.split('@')[0],
      approved: true,
      status: 'approved',
      timestamp: new Date().toISOString(),
      receiptUrl: '',
      receiptType: ''
    });
  } else {
    request.approved = true;
    request.status = 'approved';
  }

  writeDatabase(db);
  res.json({ success: true, message: `Acesso liberado para ${email}` });
});

// Route for Admins to refuse a request
app.post('/api/recusar-solicitacao', checkAdmin, (req, res) => {
  const { email } = req.body;
  if (!email) {
    return res.status(400).json({ success: false, error: 'Email é obrigatório.' });
  }

  const db = readDatabase();
  const emailLower = email.toLowerCase().trim();
  const request = db.requests.find(r => r.email === emailLower);

  if (request) {
    request.approved = false;
    request.status = 'refused';
    writeDatabase(db);
    return res.json({ success: true, message: `Solicitação de ${email} recusada.` });
  }

  res.status(404).json({ success: false, error: 'Solicitação não encontrada.' });
});

// Route for Admins to update user status manually
app.post('/api/admin/usuarios/:email/status', checkAdmin, (req, res) => {
  const emailLower = req.params.email.toLowerCase().trim();
  const { isPaid } = req.body;

  const db = readDatabase();
  const request = db.requests.find(r => r.email === emailLower);

  if (request) {
    request.approved = isPaid;
    request.status = isPaid ? 'approved' : 'none';
  } else {
    db.requests.push({
      email: emailLower,
      name: emailLower.split('@')[0],
      approved: isPaid,
      status: isPaid ? 'approved' : 'none',
      timestamp: new Date().toISOString(),
      receiptUrl: '',
      receiptType: ''
    });
  }

  writeDatabase(db);
  res.json({ success: true, message: `Status de ${emailLower} alterado para ${isPaid ? 'Premium' : 'Gratuito'}.` });
});

// Route for Admins to delete a request / user
app.post('/api/rejeitar-solicitacao', (req, res) => {
  const { email } = req.body;
  if (!email) {
    return res.status(400).json({ success: false, error: 'Email é obrigatório.' });
  }

  const db = readDatabase();
  const emailLower = email.toLowerCase().trim();
  db.requests = db.requests.filter(r => r.email !== emailLower);

  writeDatabase(db);
  res.json({ success: true, message: `Solicitação de ${email} excluída.` });
});

// Route for Admins to delete a user account and their requests
app.delete('/api/admin/usuarios/:email', checkAdmin, (req, res) => {
  const emailLower = req.params.email.toLowerCase().trim();
  const db = readDatabase();

  const userIndex = db.users.findIndex(u => u.email === emailLower);
  if (userIndex === -1) {
    return res.status(404).json({ success: false, error: 'Usuário não encontrado.' });
  }

  // Remove user
  db.users.splice(userIndex, 1);
  // Remove request
  db.requests = db.requests.filter(r => r.email !== emailLower);

  writeDatabase(db);
  res.json({ success: true, message: `Usuário ${emailLower} foi removido com sucesso.` });
});

app.listen(PORT, () => {
  console.log(`Servidor Project Ascend rodando na porta ${PORT}`);
});
