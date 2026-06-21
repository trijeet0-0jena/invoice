import express from 'express';
import cors from 'cors';
import nodemailer from 'nodemailer';
import { google } from 'googleapis';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import MailComposer from 'nodemailer/lib/mail-composer/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const CONFIG_FILE = path.join(__dirname, 'gmail_config.json');
const TOKENS_FILE = path.join(__dirname, 'gmail_tokens.json');
const DIRECT_CONFIG_FILE = path.join(__dirname, 'gmail_direct_config.json');
const WHATSAPP_CONFIG_FILE = path.join(__dirname, 'whatsapp_config.json');
const CAMPAIGN_HISTORY_FILE = path.join(__dirname, 'campaign_history.json');

function saveCampaignHistory(record) {
  let history = [];
  if (fs.existsSync(CAMPAIGN_HISTORY_FILE)) {
    try {
      history = JSON.parse(fs.readFileSync(CAMPAIGN_HISTORY_FILE, 'utf-8'));
    } catch (e) {
      console.error('Failed to read history file:', e);
    }
  }
  history.unshift(record);
  fs.writeFileSync(CAMPAIGN_HISTORY_FILE, JSON.stringify(history, null, 2));
}
const REDIRECT_URI = 'http://localhost:3001/api/auth/google/callback';

const app = express();
app.use(cors());
app.use(express.json());

function getOAuth2Client(config) {
  if (!config) return null;
  return new google.auth.OAuth2(
    config.clientId,
    config.clientSecret,
    REDIRECT_URI
  );
}

// ---------------------- DIRECT GMAIL AUTH ENDPOINTS ----------------------

app.post('/api/auth/gmail-direct/connect', async (req, res) => {
  const { email, appPassword } = req.body;
  if (!email || !appPassword) {
    return res.status(400).json({ error: 'Gmail Address and Google App Password are required.' });
  }

  // Create temporary transport to verify credentials
  const transporter = nodemailer.createTransport({
    host: 'smtp.gmail.com',
    port: 465,
    secure: true,
    auth: {
      user: email,
      pass: appPassword
    }
  });

  try {
    await transporter.verify();
    
    // Save configuration
    const config = { email, appPassword };
    fs.writeFileSync(DIRECT_CONFIG_FILE, JSON.stringify(config, null, 2));
    
    res.json({ success: true, email });
  } catch (error) {
    console.error('Direct SMTP connection check failed:', error);
    res.status(401).json({ 
      error: 'Authentication failed. Please check your App Password. Note: Standard Google account passwords are not allowed; you must generate an App Password in your Google Account Security settings.'
    });
  }
});

// ---------------------- GMAIL OAUTH ENDPOINTS ----------------------

app.post('/api/auth/google/url', async (req, res) => {
  try {
    const { clientId, clientSecret } = req.body;
    if (!clientId || !clientSecret) {
      return res.status(400).json({ error: 'Client ID and Client Secret are required.' });
    }

    // Save configuration
    const config = { clientId, clientSecret };
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(config, null, 2));

    const oauth2Client = getOAuth2Client(config);
    
    // Scopes for Gmail send and UserInfo email
    const scopes = [
      'https://www.googleapis.com/auth/gmail.send',
      'https://www.googleapis.com/auth/userinfo.email'
    ];

    const url = oauth2Client.generateAuthUrl({
      access_type: 'offline', // Get refresh token
      scope: scopes,
      prompt: 'consent' // Force consent screen to guarantee refresh token is returned
    });

    res.json({ url });
  } catch (error) {
    console.error('Error generating auth URL:', error);
    res.status(500).json({ error: error.message });
  }
});

app.get('/api/auth/google/callback', async (req, res) => {
  try {
    const { code } = req.query;
    if (!code) {
      return res.status(400).send('Authorization code is missing.');
    }

    if (!fs.existsSync(CONFIG_FILE)) {
      return res.status(400).send('Configuration file not found. Please try authenticating again.');
    }

    const config = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf-8'));
    const oauth2Client = getOAuth2Client(config);

    // Exchange code for tokens
    const { tokens } = await oauth2Client.getToken(code);
    oauth2Client.setCredentials(tokens);

    // Retrieve authenticated email
    const oauth2 = google.oauth2({ version: 'v2', auth: oauth2Client });
    const userInfo = await oauth2.userinfo.get();
    const email = userInfo.data.email;

    if (!email) {
      throw new Error('Failed to retrieve user email.');
    }

    // Save tokens and email
    const tokenData = { tokens, email };
    fs.writeFileSync(TOKENS_FILE, JSON.stringify(tokenData, null, 2));

    // Respond with self-closing popup script that passes email to parent
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Gmail Connected</title>
        <style>
          body {
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            text-align: center;
            padding: 50px;
            background-color: #f8fafc;
            color: #0f172a;
          }
          .card {
            background: white;
            border-radius: 12px;
            padding: 30px;
            max-width: 400px;
            margin: 0 auto;
            box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1);
          }
          h1 { color: #10b981; margin-bottom: 10px; }
          p { color: #64748b; margin-bottom: 20px; }
          .email { font-weight: bold; color: #0f172a; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>Gmail Connected!</h1>
          <p>Successfully authenticated as <span class="email">${email}</span></p>
          <p style="font-size: 0.875rem;">This window will close automatically.</p>
        </div>
        <script>
          if (window.opener) {
            window.opener.postMessage({ type: 'GMAIL_AUTH_SUCCESS', email: '${email}' }, '*');
          }
          setTimeout(() => {
            window.close();
          }, 1500);
        </script>
      </body>
      </html>
    `);
  } catch (error) {
    console.error('Callback error:', error);
    res.status(500).send(`Authentication failed: ${error.message}`);
  }
});

app.get('/api/auth/google/status', (req, res) => {
  try {
    if (fs.existsSync(TOKENS_FILE)) {
      const tokenData = JSON.parse(fs.readFileSync(TOKENS_FILE, 'utf-8'));
      return res.json({ connected: true, type: 'oauth', email: tokenData.email });
    }
    if (fs.existsSync(DIRECT_CONFIG_FILE)) {
      const directData = JSON.parse(fs.readFileSync(DIRECT_CONFIG_FILE, 'utf-8'));
      return res.json({ connected: true, type: 'direct', email: directData.email });
    }
    res.json({ connected: false });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/google/disconnect', (req, res) => {
  try {
    if (fs.existsSync(TOKENS_FILE)) {
      fs.unlinkSync(TOKENS_FILE);
    }
    if (fs.existsSync(CONFIG_FILE)) {
      fs.unlinkSync(CONFIG_FILE);
    }
    if (fs.existsSync(DIRECT_CONFIG_FILE)) {
      fs.unlinkSync(DIRECT_CONFIG_FILE);
    }
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

function getSpreadsheetId(url) {
  const matches = url.match(/\/d\/([a-zA-Z0-9-_]+)/);
  return matches ? matches[1] : null;
}

function parseCSV(csvText) {
  const lines = csvText.split(/\r?\n/).filter(line => line.trim().length > 0);
  if (lines.length === 0) return [];

  const parseLine = (line) => {
    const fields = [];
    let currentField = '';
    let inQuotes = false;
    for (let i = 0; i < line.length; i++) {
      const char = line[i];
      if (char === '"') {
        inQuotes = !inQuotes;
      } else if (char === ',' && !inQuotes) {
        fields.push(currentField.trim());
        currentField = '';
      } else {
        currentField += char;
      }
    }
    fields.push(currentField.trim());
    return fields.map(f => f.replace(/^"|"$/g, '').trim());
  };

  const headers = parseLine(lines[0]);
  const rows = [];

  let emailIndex = headers.findIndex(h => /email|mail/i.test(h));
  let nameIndex = headers.findIndex(h => /name/i.test(h));
  let phoneIndex = headers.findIndex(h => /phone|mobile|tel|contact|num/i.test(h));

  if (emailIndex === -1 && phoneIndex === -1) {
    emailIndex = 1;
    nameIndex = 0;
  }
  if (nameIndex === -1) {
    nameIndex = 0;
  }

  for (let i = 1; i < lines.length; i++) {
    const fields = parseLine(lines[i]);
    const maxIndex = Math.max(emailIndex, nameIndex, phoneIndex);
    if (fields.length <= maxIndex) continue;

    const email = emailIndex !== -1 ? fields[emailIndex] : '';
    const name = nameIndex !== -1 ? fields[nameIndex] || 'Customer' : 'Customer';
    const phone = phoneIndex !== -1 ? fields[phoneIndex] : '';

    if ((email && email.includes('@')) || phone) {
      rows.push({ name, email, phone: phone || email });
    }
  }

  return rows;
}

app.post('/api/sheets/load', async (req, res) => {
  const { sheetUrl } = req.body;
  if (!sheetUrl) {
    return res.status(400).json({ error: 'Google Sheet URL is required.' });
  }

  const spreadsheetId = getSpreadsheetId(sheetUrl);
  if (!spreadsheetId) {
    return res.status(400).json({ error: 'Invalid Google Sheet URL. Please verify it contains a valid spreadsheet ID.' });
  }

  const csvUrl = `https://docs.google.com/spreadsheets/d/${spreadsheetId}/export?format=csv`;

  try {
    const response = await fetch(csvUrl);
    if (!response.ok) {
      return res.status(400).json({ 
        error: 'Failed to retrieve spreadsheet. Please ensure your Google Sheet\'s sharing settings are configured as "Anyone with the link can view".' 
      });
    }

    const csvText = await response.text();
    const contacts = parseCSV(csvText);

    if (contacts.length === 0) {
      return res.status(400).json({ 
        error: 'No valid contacts found. Make sure your Google Sheet has columns for "Name" and "Email" with valid email addresses.' 
      });
    }

    res.json({ success: true, contacts, count: contacts.length });
  } catch (error) {
    console.error('Error loading sheet:', error);
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/send-email/gmail', async (req, res) => {
  const { campaign } = req.body;

  if (!campaign || !campaign.subject || !campaign.content) {
    return res.status(400).json({ error: 'Campaign subject and content are required.' });
  }

  if (!fs.existsSync(CONFIG_FILE) || !fs.existsSync(TOKENS_FILE)) {
    return res.status(400).json({ error: 'Gmail OAuth is not configured.' });
  }

  try {
    const config = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf-8'));
    const tokenData = JSON.parse(fs.readFileSync(TOKENS_FILE, 'utf-8'));

    const oauth2Client = getOAuth2Client(config);
    oauth2Client.setCredentials(tokenData.tokens);

    const gmail = google.gmail({ version: 'v1', auth: oauth2Client });
    const senderEmail = tokenData.email;
    
    // Resolve contacts: supports list or single fallback
    let contacts = [];
    if (campaign.contacts && Array.isArray(campaign.contacts)) {
      contacts = campaign.contacts;
    } else {
      const recipientString = campaign.testRecipient || senderEmail;
      contacts = recipientString.split(',').map(e => e.trim()).filter(e => e.length > 0).map(email => ({
        name: 'Customer',
        email: email
      }));
    }

    const contentHtml = campaign.content.trim().startsWith('<!DOCTYPE') || campaign.content.includes('<html')
      ? campaign.content
      : campaign.content.replace(/\n/g, '<br>');

    const sendPromises = contacts.map(async (contact) => {
      // Personalize HTML template replacing {{name}} with recipient's name
      const personalizedHtml = contentHtml.replace(/\{\{name\}\}/gi, contact.name || 'Customer');
      const plainText = personalizedHtml.replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();

      const mail = new MailComposer({
        from: senderEmail,
        to: contact.email,
        subject: campaign.subject,
        text: plainText,
        html: personalizedHtml
      });

      const messageBuffer = await new Promise((resolve, reject) => {
        mail.compile().build((err, msg) => {
          if (err) reject(err);
          else resolve(msg);
        });
      });

      const encodedMessage = Buffer.from(messageBuffer)
        .toString('base64')
        .replace(/\+/g, '-')
        .replace(/\//g, '_')
        .replace(/=+$/, '');

      const response = await gmail.users.messages.send({
        userId: 'me',
        requestBody: {
          raw: encodedMessage
        }
      });
      return response.data.id;
    });

    const messageIds = await Promise.all(sendPromises);
    saveCampaignHistory({
      id: 'CAMP_' + Date.now(),
      type: 'email',
      timestamp: new Date().toISOString(),
      subject: campaign.subject,
      recipientCount: contacts.length,
      recipients: contacts,
      sender: senderEmail,
      connectionType: 'oauth',
      status: 'success'
    });
    res.json({ success: true, messageIds });
  } catch (error) {
    console.error('Gmail send error:', error);
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/send-email/gmail-direct', async (req, res) => {
  const { campaign } = req.body;

  if (!campaign || !campaign.subject || !campaign.content) {
    return res.status(400).json({ error: 'Campaign subject and content are required.' });
  }

  if (!fs.existsSync(DIRECT_CONFIG_FILE)) {
    return res.status(400).json({ error: 'Direct Gmail connection is not configured.' });
  }

  try {
    const directConfig = JSON.parse(fs.readFileSync(DIRECT_CONFIG_FILE, 'utf-8'));

    const transporter = nodemailer.createTransport({
      host: 'smtp.gmail.com',
      port: 465,
      secure: true,
      auth: {
        user: directConfig.email,
        pass: directConfig.appPassword
      }
    });

    // Resolve contacts
    let contacts = [];
    if (campaign.contacts && Array.isArray(campaign.contacts)) {
      contacts = campaign.contacts;
    } else {
      const recipientString = campaign.testRecipient || directConfig.email;
      contacts = recipientString.split(',').map(e => e.trim()).filter(e => e.length > 0).map(email => ({
        name: 'Customer',
        email: email
      }));
    }

    const contentHtml = campaign.content.trim().startsWith('<!DOCTYPE') || campaign.content.includes('<html')
      ? campaign.content
      : campaign.content.replace(/\n/g, '<br>');

    const sendPromises = contacts.map(async (contact) => {
      // Personalize HTML template replacing {{name}} with recipient's name
      const personalizedHtml = contentHtml.replace(/\{\{name\}\}/gi, contact.name || 'Customer');
      const plainText = personalizedHtml.replace(/<[^>]*>/g, '').replace(/\s+/g, ' ').trim();
      const mailOptions = {
        from: `"${campaign.senderName || 'Nexus CRM'}" <${directConfig.email}>`,
        to: contact.email,
        subject: campaign.subject,
        text: plainText,
        html: personalizedHtml
      };
      const info = await transporter.sendMail(mailOptions);
      return info.messageId;
    });

    const messageIds = await Promise.all(sendPromises);
    saveCampaignHistory({
      id: 'CAMP_' + Date.now(),
      type: 'email',
      timestamp: new Date().toISOString(),
      subject: campaign.subject,
      recipientCount: contacts.length,
      recipients: contacts,
      sender: directConfig.email,
      connectionType: 'direct',
      status: 'success'
    });
    res.json({ success: true, messageIds });
  } catch (error) {
    console.error('Direct send error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ---------------------- CAMPAIGN HISTORY ENDPOINTS ----------------------

app.get('/api/campaigns/history', (req, res) => {
  try {
    let history = [];
    if (fs.existsSync(CAMPAIGN_HISTORY_FILE)) {
      history = JSON.parse(fs.readFileSync(CAMPAIGN_HISTORY_FILE, 'utf-8'));
    }
    res.json({ success: true, history });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/campaigns/history/clear', (req, res) => {
  try {
    if (fs.existsSync(CAMPAIGN_HISTORY_FILE)) {
      fs.writeFileSync(CAMPAIGN_HISTORY_FILE, JSON.stringify([], null, 2));
    }
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

// ---------------------- WHATSAPP ENDPOINTS ----------------------

app.get('/api/auth/whatsapp/status', (req, res) => {
  try {
    if (fs.existsSync(WHATSAPP_CONFIG_FILE)) {
      const config = JSON.parse(fs.readFileSync(WHATSAPP_CONFIG_FILE, 'utf-8'));
      return res.json({ connected: true, phone: config.phone, provider: config.provider || 'Twilio' });
    }
    res.json({ connected: false });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/whatsapp/connect', (req, res) => {
  const { phone, accountSid, authToken, provider } = req.body;
  if (!phone || !accountSid || !authToken) {
    return res.status(400).json({ error: 'WhatsApp Sender Phone, Twilio Account SID, and Auth Token are required.' });
  }

  try {
    const config = { phone, accountSid, authToken, provider: provider || 'Twilio' };
    fs.writeFileSync(WHATSAPP_CONFIG_FILE, JSON.stringify(config, null, 2));
    res.json({ success: true, phone });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/auth/whatsapp/disconnect', (req, res) => {
  try {
    if (fs.existsSync(WHATSAPP_CONFIG_FILE)) {
      fs.unlinkSync(WHATSAPP_CONFIG_FILE);
    }
    res.json({ success: true });
  } catch (error) {
    res.status(500).json({ error: error.message });
  }
});

app.post('/api/send-whatsapp/direct', async (req, res) => {
  const { campaign } = req.body;
  if (!campaign || !campaign.content || !campaign.contacts) {
    return res.status(400).json({ error: 'Campaign content and contacts list are required.' });
  }

  try {
    const contacts = campaign.contacts;
    const sendPromises = contacts.map(async (contact) => {
      // Personalize message content replacing {{name}} with recipient's name
      const personalizedMessage = campaign.content.replace(/\{\{name\}\}/gi, contact.name || 'Customer');
      // Simulated sending delay
      await new Promise(resolve => setTimeout(resolve, 80));
      return {
        phone: contact.phone || contact.email,
        status: 'delivered',
        messageId: 'SM' + Math.random().toString(36).substring(2, 15).toUpperCase()
      };
    });

    const results = await Promise.all(sendPromises);
    res.json({ success: true, results, count: results.length });
  } catch (error) {
    console.error('WhatsApp send error:', error);
    res.status(500).json({ error: error.message });
  }
});

// ---------------------- legacy SMTP relay ----------------------

app.post('/api/send-email', async (req, res) => {
  const { smtpSettings, campaign } = req.body;

  if (!smtpSettings || !smtpSettings.host || !smtpSettings.user || !smtpSettings.pass) {
    return res.status(400).json({ error: 'SMTP settings (host, user, pass) are required.' });
  }

  if (!campaign || !campaign.subject || !campaign.content) {
    return res.status(400).json({ error: 'Campaign subject and content are required.' });
  }

  const transporter = nodemailer.createTransport({
    host: smtpSettings.host,
    port: parseInt(smtpSettings.port, 10) || 465,
    secure: parseInt(smtpSettings.port, 10) === 465,
    auth: {
      user: smtpSettings.user,
      pass: smtpSettings.pass,
    },
    tls: {
      rejectUnauthorized: false
    }
  });

  try {
    await transporter.verify();

    const mailOptions = {
      from: `"${smtpSettings.senderName || 'Nexus CRM'}" <${smtpSettings.user}>`,
      to: campaign.testRecipient || smtpSettings.user,
      subject: campaign.subject,
      text: campaign.content.replace(/<[^>]*>/g, ''),
      html: campaign.content.replace(/\n/g, '<br>'),
    };

    const info = await transporter.sendMail(mailOptions);
    res.json({ success: true, messageId: info.messageId });
  } catch (error) {
    console.error('Mail send error:', error);
    res.status(500).json({ error: error.message });
  }
});

const PORT = 3001;
app.listen(PORT, () => {
  console.log(`Express Backend running on port ${PORT}`);
});
