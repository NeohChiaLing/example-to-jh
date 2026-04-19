const nodemailer = require('nodemailer');

const {
  SMTP_HOST,
  SMTP_PORT = '465',
  SMTP_SECURE = 'true',
  SMTP_USER,
  SMTP_PASS,
  MAIL_FROM = 'admin@uumis.com.my'
} = process.env;

let transporter = null;

function getTransporter() {
  if (transporter) return transporter;
  if (!SMTP_HOST || !SMTP_USER || !SMTP_PASS) {
    console.warn('⚠️ EMAIL SKIPPED: Missing SMTP_HOST, SMTP_USER, or SMTP_PASS in .env');
    return null;
  }

  transporter = nodemailer.createTransport({
    host: SMTP_HOST,
    port: Number(SMTP_PORT),
    secure: String(SMTP_SECURE).toLowerCase() === 'true',
    auth: { user: SMTP_USER, pass: SMTP_PASS }
  });
  return transporter;
}

async function sendEmail({ to, subject, text, html, attachments }) {
  const t = getTransporter();
  if (!t) return { skipped: true };
  
  try {
    console.log(`📧 Attempting to send email to: ${to}...`);
    const info = await t.sendMail({
      from: MAIL_FROM,
      to,
      subject,
      text,
      html,
      attachments
    });
    console.log(`✅ Email successfully sent to ${to}! Message ID: ${info.messageId}`);
    return { skipped: false, info };
  } catch (error) {
    // THIS IS THE CRITICAL PART: It will tell you EXACTLY why it failed
    console.error(`❌ NODEMAILER ERROR when sending to ${to}:`, error.message);
    throw error; 
  }
}

module.exports = {
  sendEmail
};
