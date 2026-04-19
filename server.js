require('dotenv/config');
const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const { pool, getDbConfigStatus, mysqlBitToBool, sanitizeUser } = require('./db.js');
const { sendEmail } = require('./email.js');

const app = express();

app.use(express.json({ limit: '25mb' }));
app.use(express.urlencoded({ extended: true, limit: '25mb' }));

const corsOrigins = String(process.env.CORS_ORIGIN || '*')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, cb) {
      if (!origin) return cb(null, true);
      if (corsOrigins.includes('*') || corsOrigins.includes(origin)) return cb(null, true);
      return cb(new Error(`CORS blocked origin: ${origin}`));
    },
    credentials: true
  })
);

function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

function ok(res, payload) {
  res.json(payload);
}

function badRequest(res, message) {
  res.status(400).json({ message });
}

function unauthorized(res, message) {
  res.status(401).json({ message });
}

function requireCmsWriteKey(req, res, next) {
  const requiredKey = process.env.CMS_ADMIN_KEY;
  if (!requiredKey) return next();

  const suppliedKey = req.get('x-admin-publish-key') || req.body && req.body.publishKey;
  if (suppliedKey === requiredKey) return next();

  return res.status(403).json({ message: 'CMS publish key is invalid or missing' });
}

app.get('/api/health', asyncHandler(async (_req, res) => {
  const staticDir = process.env.STATIC_DIR || 'public';
  const staticPath = path.resolve(__dirname, '..', staticDir);
  const status = {
    ok: true,
    runtime: 'node',
    nodeVersion: process.version,
    port: process.env.PORT || 'not set',
    serveStatic: String(process.env.SERVE_STATIC || 'false'),
    staticDir,
    staticIndexExists: fs.existsSync(path.join(staticPath, 'index.html')),
    db: getDbConfigStatus()
  };

  try {
    await pool.query('SELECT 1');
    status.db.connected = true;
  } catch (error) {
    status.db.connected = false;
    status.db.error = error.message;
  }

  ok(res, status);
}));

// ==========================================
// AUTH + USER MANAGEMENT
// ==========================================

app.get(
  '/api/users',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM users ORDER BY id ASC');
    const parents = rows.filter(r => String(r.role).toLowerCase() === 'parent');

    ok(res, rows.map((r) => {
      const parent = parents.find(p => p.id === r.parent_id);
      return {
        ...sanitizeUser(r),
        parent_id: r.parent_id,
        parentId: r.parent_id,
        child_user_id: r.child_user_id,
        parentName: parent ? parent.full_name : null,
        parentEmail: parent ? parent.email : null,
        parent_name: parent ? parent.full_name : null,
        parent_email: parent ? parent.email : null,
        enabled: mysqlBitToBool(r.is_enabled),
        is_enabled: mysqlBitToBool(r.is_enabled)
      };
    }));
  })
);

app.post(
  '/api/login',
  asyncHandler(async (req, res) => {
    const loginId = req.body?.username;
    const password = req.body?.password;
    if (!loginId || !password) return badRequest(res, 'Missing username/password');

    const [rows] = await pool.query(
      'SELECT * FROM users WHERE username = ? OR email = ? LIMIT 1',
      [loginId, loginId]
    );
    const user = rows[0];
    if (!user) return unauthorized(res, 'Invalid credentials');

    if (String(user.password || '') !== String(password)) return unauthorized(res, 'Invalid credentials');
    if (!mysqlBitToBool(user.is_enabled)) {
      return unauthorized(res, 'Please check your email to verify your account first.');
    }

    // --- DYNAMIC CHILD FINDER ---
    let childId = user.child_user_id || user.child_id;

    if (String(user.role).toLowerCase() === 'parent' && !childId) {
      const [children] = await pool.query('SELECT id FROM users WHERE parent_id = ? LIMIT 1', [user.id]);
      if (children && children[0]) {
         childId = children[0].id;
      }
    }

    ok(res, {
      message: 'Login successful',
      user: {
        ...sanitizeUser(user),
        parent_id: user.parent_id,
        parentId: user.parent_id,
        child_user_id: childId,
        childUserId: childId,
        childId: childId,
        enabled: true,
        is_enabled: true
      }
    });
  })
);

app.post(
  '/api/register',
  asyncHandler(async (req, res) => {
    const { username, email, password, fullName, phone, role } = req.body || {};
    if (!username || !email || !password) return badRequest(res, 'Missing required fields');

    const [[userByUsername]] = await pool.query('SELECT id FROM users WHERE username = ? LIMIT 1', [
      username
    ]);
    if (userByUsername) return badRequest(res, 'Username taken');

    const [[userByEmail]] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
    if (userByEmail) return badRequest(res, 'Email already registered');

    const [result] = await pool.query(
      'INSERT INTO users (username, email, password, full_name, phone, role, is_enabled) VALUES (?,?,?,?,?,?,b\'1\')',
      [username, email, password, fullName || username, phone || '', (role || 'student').toLowerCase()]
    );

    ok(res, { message: 'Registered', id: result.insertId });
  })
);

app.post(
  '/api/users/invite',
  asyncHandler(async (req, res) => {
    const { email, role } = req.body || {};
    if (!email || !role) return badRequest(res, 'Missing email or role');

    const [[existingUser]] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [email]);
    if (existingUser) return badRequest(res, 'Email is already registered in the system.');

    const tempPassword = Math.random().toString(36).slice(-8);
    const username = email.split('@')[0];

    const [result] = await pool.query(
      `INSERT INTO users (username, email, password, full_name, role, is_enabled, profile_status)
       VALUES (?, ?, ?, ?, ?, b'1', 'APPROVED')`,
      [username, email, tempPassword, username, String(role).toLowerCase()]
    );

    const subject = `Welcome to UUMIS! Your ${role.toUpperCase()} Account Details`;
    const body = 
      `Hello,\n\n` +
      `You have been invited to join the UUMIS portal as a ${role.toUpperCase()}.\n\n` +
      `Here are your temporary login details to access the system:\n` +
      `Email: ${email}\n` +
      `Password: ${tempPassword}\n\n` +
      `Please log in using the link below. We highly recommend changing your password immediately after logging in.\n` +
      `https://uumis.com.my/login\n\n` +
      `Welcome aboard!\nUUMIS Administration`;

   const emailStatus = await sendEmail({ to: email, subject, text: body }).catch(err => {
  return { error: err.message };
});

if (emailStatus && emailStatus.skipped) {
  return res.status(400).json({ message: "User saved to DB, but email SKIPPED. Check .env file!" });
} else if (emailStatus && emailStatus.error) {
  return res.status(400).json({ message: "User saved to DB, but email FAILED: " + emailStatus.error });
}

ok(res, { message: 'Invitation sent successfully and email delivered!', id: result.insertId });
  })
);

app.post(
  '/api/apply',
  asyncHandler(async (req, res) => {
    const user = req.body || {};
    if (!user.username || !user.email) return badRequest(res, 'Missing username/email');

    const [[u1]] = await pool.query('SELECT id FROM users WHERE username = ? LIMIT 1', [user.username]);
    if (u1) return badRequest(res, 'Username taken');
    const [[u2]] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [user.email]);
    if (u2) return badRequest(res, 'Email already registered');

    await pool.query(
      `INSERT INTO users
        (username, email, password, full_name, phone, role, is_enabled, bio, profile_json, profile_status)
       VALUES (?,?,?,?,?,?,b'0',?,?,?)`,
      [
        user.username,
        user.email,
        user.password || 'PendingApproval123!',
        user.fullName || user.username,
        user.phone || '',
        String(user.role || 'student').toLowerCase(),
        user.bio || 'Unassigned',
        user.profileJson || null,
        user.profileStatus || 'PENDING'
      ]
    );

    const subject = 'Application Received - UUMIS Registration';
    const body =
      `Dear ${user.fullName || user.username},\n\n` +
      'Your registration application has been successfully received! ' +
      'Our administration team will review your details shortly.\n\n' +
      'Once your account is approved and activated by the school, you can log in to the student portal using this link:\n' +
      'https://uumis.com.my/login\n\n' +
      'Thank you,\nUUMIS Administration';

    await sendEmail({ to: user.email, subject, text: body }).catch(() => {});

    ok(res, { message: 'Application submitted successfully' });
  })
);

app.post(
  '/api/verify',
  asyncHandler(async (req, res) => {
    const email = req.body?.email;
    const code = req.body?.code;
    if (!email || !code) return badRequest(res, 'Missing email/code');

    const [rows] = await pool.query('SELECT * FROM users WHERE email = ? LIMIT 1', [email]);
    const user = rows[0];
    if (!user) return badRequest(res, 'Invalid Code');
    if (String(user.verification_code || '') !== String(code)) return badRequest(res, 'Invalid Code');

    await pool.query('UPDATE users SET is_enabled = b\'1\', verification_code = NULL WHERE id = ?', [user.id]);
    ok(res, { message: 'Verified' });
  })
);

app.post(
  '/api/forgot-password',
  asyncHandler(async (req, res) => {
    const emailOrUsername = req.body?.email;
    if (!emailOrUsername) return badRequest(res, 'Missing email');

    const [rows] = await pool.query('SELECT * FROM users WHERE email = ? OR username = ? LIMIT 1', [
      emailOrUsername,
      emailOrUsername
    ]);
    const user = rows[0];
    if (!user) return badRequest(res, 'User not found');

    const code = String(Math.floor(Math.random() * 900000) + 100000);
    await pool.query('UPDATE users SET verification_code = ? WHERE id = ?', [code, user.id]);

    await sendEmail({
      to: user.email,
      subject: 'Reset Password Code',
      text: `Your code is: ${code}`
    }).catch(() => {});

    ok(res, { message: 'Code sent' });
  })
);

app.post(
  '/api/reset-password',
  asyncHandler(async (req, res) => {
    const { email, code, newPassword } = req.body || {};
    if (!email || !code || !newPassword) return badRequest(res, 'Missing email/code/newPassword');

    const [rows] = await pool.query('SELECT * FROM users WHERE email = ? LIMIT 1', [email]);
    const user = rows[0];
    if (!user) return badRequest(res, 'Invalid Code or Email');

    if (String(user.verification_code || '') !== String(code)) return badRequest(res, 'Invalid Code or Email');

    await pool.query('UPDATE users SET password = ?, verification_code = NULL WHERE id = ?', [
      newPassword,
      user.id
    ]);
    ok(res, { message: 'Password reset successful' });
  })
);

// --- HELPER FUNCTION FOR SMART LINKING ---
async function linkParentSafely(id, body, updates, values) {
  let incomingParent = body.parentId !== undefined ? body.parentId :
                       body.parent_id !== undefined ? body.parent_id :
                       body.parent !== undefined ? body.parent :
                       body.parentAccount !== undefined ? body.parentAccount :
                       body.parentEmail !== undefined ? body.parentEmail : undefined;
  
  if (incomingParent !== undefined && incomingParent !== null && incomingParent !== '') {
    let actualParentId = null;

    if (typeof incomingParent === 'object') {
      actualParentId = incomingParent.id || incomingParent.userId || incomingParent.user_id;
      if (!actualParentId && incomingParent.email) {
        const [pRows] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [incomingParent.email.trim()]);
        if (pRows[0]) actualParentId = pRows[0].id;
      }
    } else if (typeof incomingParent === 'string') {
      if (incomingParent.includes('@')) {
        const [pRows] = await pool.query('SELECT id FROM users WHERE email = ? LIMIT 1', [incomingParent.trim()]);
        if (pRows[0]) actualParentId = pRows[0].id;
      } else if (!isNaN(Number(incomingParent))) {
        actualParentId = Number(incomingParent);
      } else {
        const [pRows] = await pool.query('SELECT id FROM users WHERE username = ? LIMIT 1', [incomingParent.trim()]);
        if (pRows[0]) actualParentId = pRows[0].id;
      }
    } else if (typeof incomingParent === 'number') {
      actualParentId = incomingParent;
    }

    if (actualParentId) {
      updates.push('parent_id = ?');
      values.push(actualParentId);
      await pool.query('UPDATE users SET child_user_id = ? WHERE id = ?', [id, actualParentId]).catch(()=>{});
    }
  } else if (incomingParent === '' || incomingParent === 'null') {
    updates.push('parent_id = NULL');
    await pool.query('UPDATE users SET child_user_id = NULL WHERE child_user_id = ?', [id]).catch(()=>{});
  }
}
// ----------------------------------------

app.put(
  '/api/users/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');

    const body = req.body || {};
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    const user = rows[0];
    if (!user) return res.status(404).json({ message: 'Not found' });

    const updates = [];
    const values = [];
    const setIf = (col, val) => {
      if (val === undefined) return;
      updates.push(`${col} = ?`);
      values.push(val);
    };

    setIf('full_name', body.fullName);
    setIf('phone', body.phone);
    setIf('bio', body.bio);
    setIf('avatar', body.avatar);
    setIf('language_pref', body.languagePreference);
    setIf('profile_json', body.profileJson);
    setIf('profile_status', body.profileStatus);
    setIf('student_id', body.studentId);
    if (body.enabled !== undefined || body.is_enabled !== undefined) {
      const enabledVal = body.enabled ?? body.is_enabled;
      updates.push('is_enabled = ?');
      values.push(enabledVal ? 1 : 0);
    }
    setIf('total_paid', body.totalPaid);
    setIf('outstanding_due', body.outstandingDue);

    await linkParentSafely(id, body, updates, values);

    if (updates.length > 0) {
      await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, [...values, id]);
    }

    const [updatedRows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    
    let parentObj = null;
    if (updatedRows[0].parent_id) {
       const [pRows] = await pool.query('SELECT full_name, email FROM users WHERE id = ? LIMIT 1', [updatedRows[0].parent_id]);
       parentObj = pRows[0];
    }

    ok(res, { 
      message: 'Profile updated!', 
      user: {
        ...sanitizeUser(updatedRows[0]),
        parent_id: updatedRows[0].parent_id,
        parentId: updatedRows[0].parent_id,
        child_user_id: updatedRows[0].child_user_id,
        parentName: parentObj ? parentObj.full_name : null,
        parentEmail: parentObj ? parentObj.email : null
      }
    });
  })
);

app.delete(
  '/api/users/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    try {
      await pool.query('DELETE FROM users WHERE id = ?', [id]);
      ok(res, { message: 'User deleted successfully' });
    } catch (_e) {
      res.status(400).json({
        message: 'Cannot delete user. They might have pending assignments or records.'
      });
    }
  })
);

app.get(
  '/api/students',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM users WHERE LOWER(role) = ? ORDER BY id ASC', ['student']);
    const [parents] = await pool.query("SELECT id, full_name, email FROM users WHERE LOWER(role) = 'parent'");

    ok(res, rows.map((r) => {
      const parent = parents.find(p => p.id === r.parent_id);
      return {
        ...sanitizeUser(r),
        parent_id: r.parent_id,
        parentId: r.parent_id,
        child_user_id: r.child_user_id,
        parentName: parent ? parent.full_name : null,
        parentEmail: parent ? parent.email : null,
        parent_name: parent ? parent.full_name : null,
        parent_email: parent ? parent.email : null,
        enabled: mysqlBitToBool(r.is_enabled),
        is_enabled: mysqlBitToBool(r.is_enabled)
      };
    }));
  })
);

app.put(
  '/api/students/:id/approve',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');

    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    const user = rows[0];
    if (!user) return res.status(404).json({ message: 'Not found' });

    await pool.query('UPDATE users SET is_enabled = b\'1\', profile_status = \'APPROVED\' WHERE id = ?', [id]);

    if (!user.student_id) {
      const [students] = await pool.query(
        "SELECT student_id FROM users WHERE LOWER(role) = 'student' AND student_id IS NOT NULL"
      );
      let maxId = 1000;
      for (const s of students) {
        const n = Number.parseInt(s.student_id, 10);
        if (Number.isFinite(n) && n > maxId) maxId = n;
      }
      const nextId = String(maxId + 1);
      await pool.query('UPDATE users SET student_id = ? WHERE id = ?', [nextId, id]);
      ok(res, { message: `Student approved successfully! Assigned ID: ${nextId}` });
      return;
    }

    ok(res, { message: `Student approved successfully! Assigned ID: ${user.student_id}` });
  })
);

app.put(
  '/api/students/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    const body = req.body || {};

    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    const user = rows[0];
    if (!user) return res.status(404).json({ message: 'Not found' });

    const updates = [];
    const values = [];
    const setIf = (col, val) => {
      if (val === undefined) return;
      updates.push(`${col} = ?`);
      values.push(val);
    };

    setIf('full_name', body.fullName);
    setIf('phone', body.phone);
    setIf('bio', body.bio);
    setIf('student_id', body.studentId);
    setIf('profile_json', body.profileJson);
    setIf('profile_status', body.profileStatus);
    setIf('avatar', body.avatar);
    setIf('total_paid', body.totalPaid);
    setIf('outstanding_due', body.outstandingDue);
    if (body.enabled !== undefined || body.is_enabled !== undefined) {
      const enabledVal = body.enabled ?? body.is_enabled;
      updates.push('is_enabled = ?');
      values.push(enabledVal ? 1 : 0);
    }

    await linkParentSafely(id, body, updates, values);

    if (updates.length > 0) {
      await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, [...values, id]);
    }

    const [updatedRows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    
    let parentObj = null;
    if (updatedRows[0].parent_id) {
       const [pRows] = await pool.query('SELECT full_name, email FROM users WHERE id = ? LIMIT 1', [updatedRows[0].parent_id]);
       parentObj = pRows[0];
    }

    ok(res, { 
      message: 'Student details updated successfully!', 
      user: {
        ...sanitizeUser(updatedRows[0]),
        parent_id: updatedRows[0].parent_id,
        parentId: updatedRows[0].parent_id,
        child_user_id: updatedRows[0].child_user_id,
        parentName: parentObj ? parentObj.full_name : null,
        parentEmail: parentObj ? parentObj.email : null
      }
    });
  })
);

app.get(
  '/api/teachers',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query(
      "SELECT * FROM users WHERE role IS NOT NULL AND LOWER(TRIM(role)) = 'teacher' ORDER BY id ASC"
    );
    ok(res, rows.map(sanitizeUser));
  })
);

app.put(
  '/api/teachers/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');

    const body = req.body || {};
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    const user = rows[0];
    if (!user) return res.status(404).json({ message: 'Not found' });

    const updates = [];
    const values = [];
    const setIf = (col, val) => {
      if (val === undefined) return;
      updates.push(`${col} = ?`);
      values.push(val);
    };

    setIf('full_name', body.fullName);
    setIf('phone', body.phone);
    setIf('assigned_subjects', body.assignedSubjects);
    setIf('bio', body.bio);
    setIf('summary', body.summary);
    setIf('hard_skills', body.hardSkills);
    setIf('soft_skills', body.softSkills);
    setIf('philosophy', body.philosophy);
    setIf('schedule_json', body.scheduleJson);
    setIf('certificates_json', body.certificatesJson);

    if (updates.length > 0) {
      await pool.query(`UPDATE users SET ${updates.join(', ')} WHERE id = ?`, [...values, id]);
    }

    const [updatedRows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [id]);
    ok(res, { message: 'Teacher updated successfully!', user: sanitizeUser(updatedRows[0]) });
  })
);

app.get(
  '/api/parents',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query("SELECT * FROM users WHERE LOWER(role) = 'parent' ORDER BY id ASC");
    ok(res, rows.map((r) => ({
      ...sanitizeUser(r),
      parent_id: r.parent_id,
      child_user_id: r.child_user_id
    })));
  })
);

app.get(
  '/api/dashboard/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid id');
    const [rows] = await pool.query('SELECT * FROM users WHERE id = ? LIMIT 1', [studentId]);
    const user = rows[0];
    if (!user) return res.status(404).json({ message: 'Not found' });
    
    let parentObj = null;
    if (user.parent_id) {
       const [pRows] = await pool.query('SELECT full_name, email FROM users WHERE id = ? LIMIT 1', [user.parent_id]);
       parentObj = pRows[0];
    }

    ok(res, {
      ...sanitizeUser(user),
      parent_id: user.parent_id,
      parentId: user.parent_id,
      child_user_id: user.child_user_id,
      parentName: parentObj ? parentObj.full_name : null,
      parentEmail: parentObj ? parentObj.email : null,
      parent_name: parentObj ? parentObj.full_name : null,
      parent_email: parentObj ? parentObj.email : null
    });
  })
);

app.put(
  '/api/users/:id/role',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    const role = req.body?.role;
    if (!Number.isFinite(id) || !role) return badRequest(res, 'Missing id/role');
    await pool.query('UPDATE users SET role = ? WHERE id = ?', [String(role).toLowerCase(), id]);
    ok(res, { message: 'Role updated successfully' });
  })
);

// ==========================================
// REFUNDS
// ==========================================

app.post(
  '/api/refunds/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');
    const refund = req.body || {};
    const [result] = await pool.query(
      'INSERT INTO refund_requests (student_id, amount, date, invoice_no, reason, status) VALUES (?,?,?,?,?,?)',
      [
        studentId,
        refund.amount ?? null,
        refund.date ?? null,
        refund.invoiceNo ?? refund.invoice_no ?? null,
        refund.reason ?? null,
        'Pending'
      ]
    );
    const [rows] = await pool.query('SELECT * FROM refund_requests WHERE id = ?', [result.insertId]);
    ok(res, rows[0]);
  })
);

app.get(
  '/api/refunds/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');
    const [rows] = await pool.query(
      'SELECT * FROM refund_requests WHERE student_id = ? ORDER BY id DESC',
      [studentId]
    );
    ok(res, rows);
  })
);

app.put(
  '/api/refunds/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    const status = req.query?.status;
    if (!Number.isFinite(id) || !status) return badRequest(res, 'Missing id/status');
    await pool.query('UPDATE refund_requests SET status = ? WHERE id = ?', [String(status), id]);
    const [rows] = await pool.query('SELECT * FROM refund_requests WHERE id = ? LIMIT 1', [id]);
    if (!rows[0]) return res.status(404).json({ message: 'Not found' });
    ok(res, rows[0]);
  })
);

app.get(
  '/api/refunds/all',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM refund_requests ORDER BY id DESC');
    ok(res, rows);
  })
);

// ==========================================
// DISCOUNTS
// ==========================================

app.get(
  '/api/discounts',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM discounts ORDER BY id DESC');
    ok(res, rows.map((d) => ({ ...d, isActive: mysqlBitToBool(d.is_active) })));
  })
);

app.get(
  '/api/discounts/active',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM discounts WHERE is_active = 1 OR is_active = b\'1\' ORDER BY id DESC');
    ok(res, rows.map((d) => ({ ...d, isActive: true })));
  })
);

app.post(
  '/api/discounts',
  asyncHandler(async (req, res) => {
    const d = req.body || {};
    const [result] = await pool.query(
      `INSERT INTO discounts (title, description, start_date, end_date, is_active, file_url, file_name, file_type)
       VALUES (?,?,?,?,?,?,?,?)`,
      [
        d.title ?? null,
        d.description ?? null,
        d.startDate ?? d.start_date ?? null,
        d.endDate ?? d.end_date ?? null,
        d.isActive ? 1 : 0,
        d.fileUrl ?? d.file_url ?? null,
        d.fileName ?? d.file_name ?? null,
        d.fileType ?? d.file_type ?? null
      ]
    );
    const [rows] = await pool.query('SELECT * FROM discounts WHERE id = ?', [result.insertId]);
    ok(res, rows[0]);
  })
);

app.put(
  '/api/discounts/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    const d = req.body || {};

    const updates = [];
    const values = [];
    const setIf = (col, val) => {
      if (val === undefined) return;
      updates.push(`${col} = ?`);
      values.push(val);
    };
    setIf('title', d.title);
    setIf('description', d.description);
    setIf('start_date', d.startDate ?? d.start_date);
    setIf('end_date', d.endDate ?? d.end_date);
    if (d.isActive !== undefined || d.is_active !== undefined) {
      updates.push('is_active = ?');
      values.push((d.isActive ?? mysqlBitToBool(d.is_active)) ? 1 : 0);
    }
    if (d.fileUrl || d.file_url) {
      setIf('file_url', d.fileUrl ?? d.file_url);
      setIf('file_name', d.fileName ?? d.file_name);
      setIf('file_type', d.fileType ?? d.file_type);
    }
    if (updates.length === 0) return badRequest(res, 'No updates');
    await pool.query(`UPDATE discounts SET ${updates.join(', ')} WHERE id = ?`, [...values, id]);
    const [rows] = await pool.query('SELECT * FROM discounts WHERE id = ?', [id]);
    ok(res, rows[0]);
  })
);

// ==========================================
// WALLET
// ==========================================

app.get(
  '/api/wallet/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');

    const [[student]] = await pool.query('SELECT wallet_balance FROM users WHERE id = ? LIMIT 1', [studentId]);
    if (!student) return res.status(404).json({ message: 'Not found' });

    const [txns] = await pool.query('SELECT * FROM wallet_transactions WHERE student_id = ? ORDER BY id DESC', [
      studentId
    ]);
    ok(res, { balance: student.wallet_balance ?? 0.0, transactions: txns });
  })
);

app.post(
  '/api/wallet/student/:studentId/transaction',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');
    const txn = req.body || {};

    const [[student]] = await pool.query('SELECT wallet_balance FROM users WHERE id = ? LIMIT 1', [studentId]);
    if (!student) return res.status(404).json({ message: 'Not found' });

    let currentBalance = Number(student.wallet_balance ?? 0.0);
    const amount = Number(txn.amount ?? 0);
    const type = String(txn.type || '');
    if (type === 'Top Up') currentBalance += amount;
    else currentBalance -= amount;
    if (currentBalance < 0) currentBalance = 0.0;

    await pool.query('UPDATE users SET wallet_balance = ? WHERE id = ?', [currentBalance, studentId]);

    const [result] = await pool.query(
      'INSERT INTO wallet_transactions (student_id, amount, date, time, note, type) VALUES (?,?,?,?,?,?)',
      [
        studentId,
        amount,
        txn.date ?? null,
        txn.time ?? null,
        txn.note ?? null,
        txn.type ?? null
      ]
    );
    const [rows] = await pool.query('SELECT * FROM wallet_transactions WHERE id = ?', [result.insertId]);
    ok(res, { balance: currentBalance, transaction: rows[0], isLowBalance: currentBalance < 20.0 });
  })
);

// ==========================================
// INVENTORY
// ==========================================

app.get(
  '/api/inventory',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM inventory ORDER BY id ASC');
    ok(res, rows);
  })
);

app.post(
  '/api/inventory',
  asyncHandler(async (req, res) => {
    const inv = req.body || {};
    if (!inv.id) return badRequest(res, 'Missing inventory id');
    await pool.query(
      `INSERT INTO inventory (id, name, category, quantity, value, status, person_in_charge, pic_initials, icon, color)
       VALUES (?,?,?,?,?,?,?,?,?,?)`,
      [
        inv.id,
        inv.name ?? null,
        inv.category ?? null,
        inv.quantity ?? null,
        inv.value ?? null,
        inv.status ?? null,
        inv.personInCharge ?? inv.person_in_charge ?? null,
        inv.picInitials ?? inv.pic_initials ?? null,
        inv.icon ?? null,
        inv.color ?? null
      ]
    );
    const [rows] = await pool.query('SELECT * FROM inventory WHERE id = ?', [inv.id]);
    ok(res, rows[0]);
  })
);

app.put(
  '/api/inventory/:id',
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    const inv = req.body || {};
    const [rows] = await pool.query('SELECT * FROM inventory WHERE id = ? LIMIT 1', [id]);
    if (!rows[0]) return res.status(404).json({ message: 'Not found' });

    await pool.query(
      `UPDATE inventory SET name=?, category=?, quantity=?, value=?, status=?, person_in_charge=?, pic_initials=?, icon=?, color=? WHERE id=?`,
      [
        inv.name ?? null,
        inv.category ?? null,
        inv.quantity ?? null,
        inv.value ?? null,
        inv.status ?? null,
        inv.personInCharge ?? inv.person_in_charge ?? null,
        inv.picInitials ?? inv.pic_initials ?? null,
        inv.icon ?? null,
        inv.color ?? null,
        id
      ]
    );
    const [updated] = await pool.query('SELECT * FROM inventory WHERE id = ?', [id]);
    ok(res, updated[0]);
  })
);

app.delete(
  '/api/inventory/:id',
  asyncHandler(async (req, res) => {
    const id = req.params.id;
    await pool.query('DELETE FROM inventory WHERE id = ?', [id]);
    ok(res, { message: 'Asset deleted successfully' });
  })
);

// ==========================================
// NOTIFICATIONS / BROADCASTS (FIXED)
// ==========================================

app.get(
  '/api/notifications',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM notifications ORDER BY id DESC');
    ok(res, rows.map((n) => ({ ...n, isUrgent: mysqlBitToBool(n.is_urgent) })));
  })
);

app.post(
  '/api/notifications',
  asyncHandler(async (req, res) => {
    const n = req.body || {};
    const recipientGroup = n.recipient || 'Everyone';

    // 1. SAVE TO DATABASE FOR HISTORY
    const [result] = await pool.query(
      `INSERT INTO notifications
        (category, date, time, recipient, subject, preview, status, is_urgent, doc_name, doc_type, doc_data, image_name, image_type, image_data)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [
        n.category ?? null,
        n.date ?? null,
        n.time ?? null,
        recipientGroup,
        n.subject ?? null,
        n.preview ?? null,
        'Delivered',
        n.isUrgent ? 1 : 0,
        n.docName ?? null,
        n.docType ?? null,
        n.docData ?? null,
        n.imageName ?? null,
        n.imageType ?? null,
        n.imageData ?? null
      ]
    );

    const [rows] = await pool.query('SELECT * FROM notifications WHERE id = ?', [result.insertId]);

   // 2. DETERMINE TARGET EMAILS BASED ON ROLE
    let targetEmails = [];
    const group = String(recipientGroup).toLowerCase(); // Make it lowercase for easy matching

    if (group.includes('everyone') || group === 'all') {
      const [users] = await pool.query("SELECT email FROM users WHERE (is_enabled = 1 OR is_enabled = b'1')");
      targetEmails = users.map(u => u.email);
    } else if (group.includes('student')) {
      const [users] = await pool.query("SELECT email FROM users WHERE LOWER(role) = 'student' AND (is_enabled = 1 OR is_enabled = b'1')");
      targetEmails = users.map(u => u.email);
    } else if (group.includes('parent')) {
      const [users] = await pool.query("SELECT email FROM users WHERE LOWER(role) = 'parent' AND (is_enabled = 1 OR is_enabled = b'1')");
      targetEmails = users.map(u => u.email);
    } else if (group.includes('staff') || group.includes('teacher') || group.includes('admin')) {
      const [users] = await pool.query("SELECT email FROM users WHERE LOWER(role) IN ('teacher', 'admin', 'financial_manager', 'register_manager') AND (is_enabled = 1 OR is_enabled = b'1')");
      targetEmails = users.map(u => u.email);
    } else if (recipientGroup.includes('@')) {
      targetEmails = [recipientGroup]; // Specific single email
    }

    // Ensure no blank, null, or undefined emails try to send
    targetEmails = targetEmails.filter(e => e && String(e).trim() !== '');

    // 3. PREPARE ATTACHMENTS (PDFs and Images)
    const mailAttachments = [];
    if (n.docData && n.docName) {
       mailAttachments.push({ filename: n.docName, path: n.docData });
    }
    if (n.imageData && n.imageName) {
       mailAttachments.push({ filename: n.imageName, path: n.imageData });
    }

    // 4. DISPATCH THE EMAILS!
    if (targetEmails.length > 0) {
       const mailSubject = (n.isUrgent ? '[URGENT] ' : '') + (n.subject || 'UUMIS Notification');
       const mailBody = `Hello,\n\nYou have a new notification from UUMIS:\n\n${n.preview || ''}\n\nPlease check your UUMIS portal for more details.\n\nBest Regards,\nUUMIS Administration`;

       // Send individually to all targets so they don't see each other's emails
       await Promise.all(targetEmails.map(email =>
           sendEmail({
             to: email,
             subject: mailSubject,
             text: mailBody,
             attachments: mailAttachments
           }).catch(err => console.error(`Failed to send broadcast to ${email}:`, err))
       ));
    }

    // Return the saved DB row
    ok(res, rows[0]);
  })
);

// ==========================================
// YEAR-END PROMOTION + APPROVAL EMAILS
// ==========================================

app.post(
  '/api/students/promote-all',
  asyncHandler(async (_req, res) => {
    const gradeProgression = [
      'Kindergarten - Pre-Kindergarten',
      'Kindergarten - Kindergarten',
      'Primary - Year 1',
      'Primary - Year 2',
      'Primary - Year 3',
      'Primary - Year 4',
      'Primary - Year 5',
      'Primary - Year 6',
      'Secondary - Year 7',
      'Secondary - Year 8',
      'Secondary - Year 9',
      'Secondary - Year 10',
      'Secondary - Year 11',
      'Alumni - Graduated'
    ];

    const [students] = await pool.query(
      "SELECT id, bio FROM users WHERE LOWER(role) = 'student' AND (is_enabled = 1 OR is_enabled = b'1')"
    );
    let promotedCount = 0;
    for (const s of students) {
      const currentGrade = (s.bio || '').trim();
      if (!currentGrade) continue;
      const idx = gradeProgression.indexOf(currentGrade);
      if (idx >= 0 && idx < gradeProgression.length - 1) {
        await pool.query('UPDATE users SET bio = ? WHERE id = ?', [gradeProgression[idx + 1], s.id]);
        promotedCount++;
      }
    }
    ok(res, { message: `Success! Promoted ${promotedCount} students to their next academic level.` });
  })
);

app.post(
  '/api/send-approval-email',
  asyncHandler(async (req, res) => {
    const { studentName, studentEmail, fatherEmail, motherEmail } = req.body || {};

    if (!studentEmail) {
      return badRequest(res, 'Student email is required to send approval.');
    }

    // 1. Generate a random 8-character temporary password
    const tempPassword = Math.random().toString(36).slice(-8);

    // 2. Safely update the student's password in the database
    await pool.query('UPDATE users SET password = ? WHERE email = ?', [tempPassword, studentEmail]);

    // 3. The New Custom UUMIS Approval Email!
    const subject = 'Application Approved - Welcome to UUMIS!';
    const body =
      `Dear ${studentName || 'Student'} and Family,\n\n` +
      'Congratulations! Your registration application has been officially APPROVED by the administration.\n\n' +
      'Your account has been activated. Here are your temporary login details to access the system:\n' +
      `Email: ${studentEmail}\n` +
      `Password: ${tempPassword}\n\n` +
      'You can now log in to the UUMIS Student Portal using the link below:\n' +
      'https://uumis.com.my/login\n\n' +
      'For security reasons, we highly recommend changing your password after your first login.\n\n' +
      'We look forward to welcoming you to the school!\n\n' +
      'Best regards,\nUUMIS Administration';

    // 4. Send to student, father, and mother (if those emails exist)
    const targets = [studentEmail, fatherEmail, motherEmail].filter((x) => x && String(x).trim());
    await Promise.all(targets.map((to) => sendEmail({ to, subject, text: body }).catch(() => {})));

    ok(res, { message: 'Approval emails dispatched with temporary password.' });
  })
);

// ==========================================
// SUBJECTS
// ==========================================

app.get(
  '/api/subjects',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM subjects ORDER BY id ASC');
    ok(res, rows.map((s) => ({ ...s, active: mysqlBitToBool(s.active) })));
  })
);

app.post(
  '/api/subjects',
  asyncHandler(async (req, res) => {
    const subjects = Array.isArray(req.body) ? req.body : [];
    for (const s of subjects) {
      if (s.id) {
        await pool.query(
          `UPDATE subjects SET name=?, code=?, category=?, icon=?, active=?, level=?, year_group=? WHERE id=?`,
          [
            s.name ?? null,
            s.code ?? null,
            s.category ?? null,
            s.icon ?? null,
            s.active ? 1 : 0,
            s.level ?? null,
            s.yearGroup ?? s.year_group ?? null,
            s.id
          ]
        );
      } else {
        await pool.query(
          `INSERT INTO subjects (name, code, category, icon, active, level, year_group) VALUES (?,?,?,?,?,?,?)`,
          [
            s.name ?? null,
            s.code ?? null,
            s.category ?? null,
            s.icon ?? null,
            s.active ? 1 : 0,
            s.level ?? null,
            s.yearGroup ?? s.year_group ?? null
          ]
        );
      }
    }
    ok(res, { message: 'Subjects saved successfully!' });
  })
);

app.put(
  '/api/subjects/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    const s = req.body || {};
    await pool.query(`UPDATE subjects SET name=?, code=?, category=?, active=?, icon=? WHERE id=?`, [
      s.name ?? null,
      s.code ?? null,
      s.category ?? null,
      s.active ? 1 : 0,
      s.icon ?? null,
      id
    ]);
    ok(res, { message: 'Subject updated successfully!' });
  })
);

app.delete(
  '/api/subjects/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('DELETE FROM subjects WHERE id=?', [id]);
    ok(res, { message: 'Subject deleted successfully!' });
  })
);

// ==========================================
// FOOD
// ==========================================

app.get(
  '/api/food/items',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM food_items ORDER BY id ASC');
    ok(res, rows.map((i) => ({ ...i, active: mysqlBitToBool(i.active) })));
  })
);

app.post(
  '/api/food/items',
  asyncHandler(async (req, res) => {
    const items = Array.isArray(req.body) ? req.body : [];
    const conn = await pool.getConnection();
    try {
      await conn.beginTransaction();
      await conn.query('DELETE FROM food_items');
      for (const it of items) {
        await conn.query(
          `INSERT INTO food_items (name, category, description, price, active) VALUES (?,?,?,?,?)`,
          [it.name ?? null, it.category ?? null, it.description ?? null, it.price ?? null, it.active ? 1 : 0]
        );
      }
      await conn.commit();
    } finally {
      conn.release();
    }
    ok(res, { message: 'Menu updated successfully!' });
  })
);

app.get(
  '/api/food/orders',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM food_orders ORDER BY id DESC');
    ok(res, rows);
  })
);

app.post(
  '/api/food/orders',
  asyncHandler(async (req, res) => {
    const order = req.body || {};
    const [result] = await pool.query(
      `INSERT INTO food_orders (items, order_date, status, student_name, total_amount)
       VALUES (?,?,?,?,?)`,
      [
        order.items ?? null,
        order.orderDate ?? null,
        'PENDING',
        order.studentName ?? null,
        order.totalAmount ?? null
      ]
    );
    ok(res, { message: 'Order placed successfully!', id: result.insertId });
  })
);

app.put(
  '/api/food/orders/:id/complete',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('UPDATE food_orders SET status = ? WHERE id = ?', ['COMPLETED', id]);
    ok(res, { message: 'Order marked as completed!' });
  })
);

app.delete(
  '/api/food/orders/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('DELETE FROM food_orders WHERE id = ?', [id]);
    ok(res, { message: 'Order deleted successfully!' });
  })
);

// ==========================================
// SCHEDULES
// ==========================================

app.get(
  '/api/schedules/:level',
  asyncHandler(async (req, res) => {
    const level = req.params.level;
    const [rows] = await pool.query('SELECT * FROM level_schedules WHERE level_name = ? LIMIT 1', [level]);
    if (!rows[0]) return res.status(404).json({ message: 'Not found' });
    ok(res, rows[0]);
  })
);

app.post(
  '/api/schedules/:level',
  asyncHandler(async (req, res) => {
    const level = req.params.level;
    const data = req.body || {};
    const [rows] = await pool.query('SELECT id FROM level_schedules WHERE level_name = ? LIMIT 1', [level]);
    if (rows[0]) {
      await pool.query('UPDATE level_schedules SET headers = ?, grid_data = ? WHERE id = ?', [
        data.headers ?? null,
        data.gridData ?? data.grid_data ?? null,
        rows[0].id
      ]);
    } else {
      await pool.query('INSERT INTO level_schedules (level_name, headers, grid_data) VALUES (?,?,?)', [
        level,
        data.headers ?? null,
        data.gridData ?? data.grid_data ?? null
      ]);
    }
    ok(res, { message: 'Schedule saved successfully!' });
  })
);

// ==========================================
// LESSON PLANS
// ==========================================

app.get(
  '/api/lesson-plans',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM lesson_plans ORDER BY id DESC');
    ok(res, rows);
  })
);

app.post(
  '/api/lesson-plans',
  asyncHandler(async (req, res) => {
    const p = req.body || {};
    await pool.query(
      `INSERT INTO lesson_plans (avatar, file_name, grade, pdf_url, status, subject, teacher, teacher_id, topic)
       VALUES (?,?,?,?,?,?,?,?,?)`,
      [
        p.avatar ?? null,
        p.fileName ?? p.file_name ?? null,
        p.grade ?? null,
        p.pdfUrl ?? p.pdf_url ?? null,
        p.status ?? null,
        p.subject ?? null,
        p.teacher ?? null,
        p.teacherId ?? p.teacher_id ?? null,
        p.topic ?? null
      ]
    );
    ok(res, { message: 'Lesson Plan submitted!' });
  })
);

app.put(
  '/api/lesson-plans/:id/status',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    const status = req.body?.status;
    await pool.query('UPDATE lesson_plans SET status = ? WHERE id = ?', [status ?? null, id]);
    ok(res, { message: 'Status updated!' });
  })
);

app.delete(
  '/api/lesson-plans/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('DELETE FROM lesson_plans WHERE id = ?', [id]);
    ok(res, { message: 'Lesson Plan deleted!' });
  })
);

// ==========================================
// ASSIGNMENTS
// ==========================================

app.get(
  '/api/assignments',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM assignments ORDER BY id DESC');
    ok(res, rows);
  })
);

app.post(
  '/api/assignments',
  asyncHandler(async (req, res) => {
    const a = req.body || {};
    await pool.query(
      `INSERT INTO assignments
        (due_date, duration_hours, duration_minutes, duration_text, end_time, file_name, file_url, questions_json, quiz_date, release_marks, start_time, status, subject, topic, type, year_group)
       VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
      [
        a.dueDate ?? a.due_date ?? null,
        a.durationHours ?? a.duration_hours ?? null,
        a.durationMinutes ?? a.duration_minutes ?? null,
        a.durationText ?? a.duration_text ?? null,
        a.endTime ?? a.end_time ?? null,
        a.fileName ?? a.file_name ?? null,
        a.fileUrl ?? a.file_url ?? null,
        a.questionsJson ?? a.questions_json ?? null,
        a.quizDate ?? a.quiz_date ?? null,
        a.releaseMarks ? 1 : 0,
        a.startTime ?? a.start_time ?? null,
        a.status ?? null,
        a.subject ?? null,
        a.topic ?? null,
        a.type ?? null,
        a.yearGroup ?? a.year_group ?? null
      ]
    );
    ok(res, { message: 'Created successfully!' });
  })
);

app.put(
  '/api/assignments/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    const a = req.body || {};
    await pool.query(
      `UPDATE assignments SET
        due_date=?, duration_hours=?, duration_minutes=?, duration_text=?, end_time=?, file_name=?, file_url=?,
        questions_json=?, quiz_date=?, release_marks=?, start_time=?, status=?, subject=?, topic=?, type=?, year_group=?
       WHERE id=?`,
      [
        a.dueDate ?? a.due_date ?? null,
        a.durationHours ?? a.duration_hours ?? null,
        a.durationMinutes ?? a.duration_minutes ?? null,
        a.durationText ?? a.duration_text ?? null,
        a.endTime ?? a.end_time ?? null,
        a.fileName ?? a.file_name ?? null,
        a.fileUrl ?? a.file_url ?? null,
        a.questionsJson ?? a.questions_json ?? null,
        a.quizDate ?? a.quiz_date ?? null,
        a.releaseMarks ? 1 : 0,
        a.startTime ?? a.start_time ?? null,
        a.status ?? null,
        a.subject ?? null,
        a.topic ?? null,
        a.type ?? null,
        a.yearGroup ?? a.year_group ?? null,
        id
      ]
    );
    ok(res, { message: 'Updated successfully!' });
  })
);

app.delete(
  '/api/assignments/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('DELETE FROM assignments WHERE id=?', [id]);
    ok(res, { message: 'Deleted successfully!' });
  })
);

// ==========================================
// GRADES
// ==========================================

app.get(
  '/api/grades',
  asyncHandler(async (req, res) => {
    const { yearGroup, subject } = req.query || {};
    if (!yearGroup || !subject) return badRequest(res, 'Missing yearGroup/subject');
    const [rows] = await pool.query('SELECT * FROM student_grades WHERE year_group=? AND subject=?', [
      yearGroup,
      subject
    ]);
    ok(res, rows);
  })
);

app.get(
  '/api/grades/student/:username',
  asyncHandler(async (req, res) => {
    const username = req.params.username;
    const [rows] = await pool.query('SELECT * FROM student_grades WHERE student_username=?', [username]);
    ok(res, rows);
  })
);

app.post(
  '/api/grades',
  asyncHandler(async (req, res) => {
    const grades = Array.isArray(req.body) ? req.body : [];
    for (const g of grades) {
      const [existing] = await pool.query(
        'SELECT id FROM student_grades WHERE year_group=? AND subject=? AND student_username=? LIMIT 1',
        [g.yearGroup, g.subject, g.studentUsername]
      );
      if (existing[0]) {
        await pool.query(
          'UPDATE student_grades SET student_name=?, mark=?, grade_letter=?, status=? WHERE id=?',
          [
            g.studentName ?? null,
            g.mark ?? null,
            g.gradeLetter ?? null,
            g.status ?? null,
            existing[0].id
          ]
        );
      } else {
        await pool.query(
          `INSERT INTO student_grades (student_username, student_name, year_group, subject, mark, grade_letter, status)
           VALUES (?,?,?,?,?,?,?)`,
          [
            g.studentUsername ?? null,
            g.studentName ?? null,
            g.yearGroup ?? null,
            g.subject ?? null,
            g.mark ?? null,
            g.gradeLetter ?? null,
            g.status ?? null
          ]
        );
      }
    }
    ok(res, { message: 'Grades saved successfully!' });
  })
);

// Frontend compatibility alias: it calls /student-grades/student/:studentId (numeric user id)
app.get(
  '/api/student-grades/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');
    const [[student]] = await pool.query('SELECT username FROM users WHERE id = ? LIMIT 1', [studentId]);
    if (!student || !student.username) return ok(res, []);
    const [rows] = await pool.query('SELECT * FROM student_grades WHERE student_username=?', [student.username]);
    ok(res, rows);
  })
);

// ==========================================
// ATTENDANCE
// ==========================================

app.get(
  '/api/attendance',
  asyncHandler(async (req, res) => {
    const { yearGroup, date } = req.query || {};
    if (!yearGroup || !date) return badRequest(res, 'Missing yearGroup/date');
    const [rows] = await pool.query('SELECT * FROM attendance WHERE year_group=? AND date=?', [yearGroup, date]);
    ok(res, rows);
  })
);

app.get(
  '/api/attendance/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = req.params.studentId;
    const [rows] = await pool.query('SELECT * FROM attendance WHERE student_id=? ORDER BY date DESC', [
      studentId
    ]);
    ok(res, rows);
  })
);

app.post(
  '/api/attendance/bulk',
  asyncHandler(async (req, res) => {
    const records = Array.isArray(req.body) ? req.body : [];
    for (const r of records) {
      const [existing] = await pool.query(
        'SELECT id FROM attendance WHERE year_group=? AND date=? AND student_id=? LIMIT 1',
        [r.yearGroup, r.date, r.studentId]
      );
      if (existing[0]) {
        await pool.query(
          `UPDATE attendance SET student_name=?, time_in=?, status=?, mc_file=?, mc_url=? WHERE id=?`,
          [
            r.studentName ?? null,
            r.timeIn ?? null,
            r.status ?? null,
            r.mcFile ?? null,
            r.mcUrl ?? null,
            existing[0].id
          ]
        );
      } else {
        await pool.query(
          `INSERT INTO attendance (student_id, student_name, year_group, date, time_in, status, mc_file, mc_url)
           VALUES (?,?,?,?,?,?,?,?)`,
          [
            r.studentId ?? null,
            r.studentName ?? null,
            r.yearGroup ?? null,
            r.date ?? null,
            r.timeIn ?? null,
            r.status ?? null,
            r.mcFile ?? null,
            r.mcUrl ?? null
          ]
        );
      }
    }
    ok(res, { message: 'Attendance saved successfully!' });
  })
);

app.delete(
  '/api/attendance/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('DELETE FROM attendance WHERE id=?', [id]);
    ok(res, { message: 'Deleted Successfully' });
  })
);

app.get(
  '/api/attendance/all',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM attendance ORDER BY id DESC');
    ok(res, rows);
  })
);

// ==========================================
// PAYMENTS
// ==========================================

app.get(
  '/api/payments/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');
    const [rows] = await pool.query('SELECT * FROM payments WHERE student_id=? ORDER BY id DESC', [studentId]);
    ok(res, rows);
  })
);

app.post(
  '/api/payments/student/:studentId',
  asyncHandler(async (req, res) => {
    const studentId = Number(req.params.studentId);
    if (!Number.isFinite(studentId)) return badRequest(res, 'Invalid studentId');
    const p = req.body || {};
    const [result] = await pool.query(
      `INSERT INTO payments (student_id, amount, date, description, file_url, invoice_number, method, receipt_file, status)
       VALUES (?,?,?,?,?,?,?,?,?)`,
      [
        studentId,
        p.amount ?? null,
        p.date ?? null,
        p.description ?? null,
        p.fileUrl ?? p.file_url ?? null,
        p.invoiceNumber ?? p.invoice_number ?? null,
        p.method ?? null,
        p.receiptFile ?? p.receipt_file ?? null,
        p.status ?? 'Pending'
      ]
    );
    const [rows] = await pool.query('SELECT * FROM payments WHERE id = ?', [result.insertId]);
    ok(res, rows[0]);
  })
);

app.put(
  '/api/payments/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    const p = req.body || {};
    const updates = [];
    const values = [];
    const setIf = (col, val) => {
      if (val === undefined) return;
      updates.push(`${col} = ?`);
      values.push(val);
    };
    setIf('status', p.status);
    setIf('receipt_file', p.receiptFile ?? p.receipt_file);
    setIf('file_url', p.fileUrl ?? p.file_url);
    if (updates.length === 0) return badRequest(res, 'No updates');
    await pool.query(`UPDATE payments SET ${updates.join(', ')} WHERE id = ?`, [...values, id]);
    const [rows] = await pool.query('SELECT * FROM payments WHERE id=?', [id]);
    ok(res, rows[0] || {});
  })
);

app.delete(
  '/api/payments/:id',
  asyncHandler(async (req, res) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return badRequest(res, 'Invalid id');
    await pool.query('DELETE FROM payments WHERE id=?', [id]);
    ok(res, {});
  })
);

app.get(
  '/api/payments/all',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT * FROM payments ORDER BY id DESC');
    ok(res, rows);
  })
);

// ==========================================
// CONTENT (CMS PAGES)
// ==========================================

app.get(
  '/api/content/faculty-staff',
  asyncHandler(async (_req, res) => {
    const [rows] = await pool.query('SELECT json_data FROM page_content WHERE page_id = ? LIMIT 1', [
      'faculty-staff'
    ]);
    res.type('text/plain').send(rows[0]?.json_data || '{}');
  })
);

app.post(
  '/api/content/faculty-staff',
  requireCmsWriteKey,
  asyncHandler(async (req, res) => {
    const jsonData = typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    await pool.query(
      `INSERT INTO page_content (page_id, json_data) VALUES ('faculty-staff', ?)
       ON DUPLICATE KEY UPDATE json_data = VALUES(json_data)`,
      [jsonData]
    );
    res.type('text/plain').send('Saved successfully');
  })
);

app.get(
  '/api/content/:pageId',
  asyncHandler(async (req, res) => {
    const pageId = req.params.pageId;
    const [rows] = await pool.query('SELECT json_data FROM page_content WHERE page_id = ? LIMIT 1', [pageId]);
    res.type('text/plain').send(rows[0]?.json_data || '{}');
  })
);

app.post(
  '/api/content/:pageId',
  requireCmsWriteKey,
  asyncHandler(async (req, res) => {
    const pageId = req.params.pageId;
    const jsonData = typeof req.body === 'string' ? req.body : JSON.stringify(req.body || {});
    await pool.query(
      `INSERT INTO page_content (page_id, json_data) VALUES (?,?)
       ON DUPLICATE KEY UPDATE json_data = VALUES(json_data)`,
      [pageId, jsonData]
    );
    res.type('text/plain').send('Content saved to database!');
  })
);

app.delete(
  '/api/content/:pageId',
  requireCmsWriteKey,
  asyncHandler(async (req, res) => {
    const pageId = req.params.pageId;
    await pool.query('DELETE FROM page_content WHERE page_id = ?', [pageId]);
    res.type('text/plain').send(`Page ${pageId} reset to defaults.`);
  })
);

app.post(
  '/api/content/contact/send-email',
  asyncHandler(async (req, res) => {
    const { fullName, contactNum, email, message } = req.body || {};
    if (!fullName || !email || !message) return badRequest(res, 'Missing fields');
    const subject = `New Website Inquiry from ${fullName}`;
    const body =
      'You have received a new message:\n\n' +
      `Name: ${fullName}\n` +
      `Contact: ${contactNum || ''}\n` +
      `Email: ${email}\n` +
      `Message: ${message}`;
    await sendEmail({ to: process.env.CONTACT_TO || email, subject, text: body }).catch(() => {});
    res.type('text/plain').send('Email sent successfully!');
  })
);

// ==========================================
// ADMIN EMAIL (REJECTION)
// ==========================================

app.post(
  '/api/admin/email/send-rejection',
  asyncHandler(async (req, res) => {
    const { fullName, email, message } = req.body || {};
    if (!fullName || !email || !message) return badRequest(res, 'Missing fields');
    const subject = 'UUMIS Profile Update: Action Required';
    const body = `Dear ${fullName},\n\n${message}\n\nBest Regards,\nUUMIS Administration`;
    await sendEmail({ to: email, subject, text: body }).catch(() => {});
    res.type('text/plain').send('Email sent successfully!');
  })
);

// ==========================================
// STATIC FRONTEND (optional)
// ==========================================

const serveStatic = String(process.env.SERVE_STATIC || 'false').toLowerCase() === 'true';
if (serveStatic) {
  const staticDir = process.env.STATIC_DIR || 'public';
  const staticPath = path.resolve(__dirname, '..', staticDir);
  app.use(express.static(staticPath));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(staticPath, 'index.html'));
  });
}

// ==========================================
// ERROR HANDLING
// ==========================================

app.use((err, _req, res, _next) => {
  const msg = err?.message || 'Internal Server Error';
  console.error(err);
  res.status(500).json({ message: msg });
});

const port = Number(process.env.PORT || '8080');
const server = app.listen(port, () => {
  // eslint-disable-next-line no-console
  console.log(`UUMIS Node backend listening on :${port}`);
});

module.exports = app;

process.on('uncaughtException', (error) => {
  console.error('Uncaught exception:', error);
});

process.on('unhandledRejection', (reason) => {
  console.error('Unhandled rejection:', reason);
});
