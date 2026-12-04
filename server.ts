import 'dotenv/config';
import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { getApps, initializeApp } from 'firebase-admin/app';
import { getAuth } from 'firebase-admin/auth';
import { evaluateConsultationState } from './src/utils/videoConsultation';

interface FirebaseConfigFile {
  projectId: string;
}

const BOOTSTRAPPED_ADMIN_EMAIL = 'rr08312008@gmail.com';
const SAFE_ID_REGEX = /^[a-zA-Z0-9_-]{1,128}$/;
const RUNTIME_HMAC_SECRET = crypto.randomBytes(32);

function loadFirebaseProjectId(): string {
  const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
  const raw = fs.readFileSync(configPath, 'utf8');
  const parsed = JSON.parse(raw) as FirebaseConfigFile;
  if (!parsed.projectId) {
    throw new Error('Missing projectId in firebase-applet-config.json');
  }
  return parsed.projectId;
}

function getAllowlistedAdminEmails(): Set<string> {
  const set = new Set<string>([BOOTSTRAPPED_ADMIN_EMAIL]);
  const raw = process.env.ADMIN_EMAILS || '';
  for (const part of raw.split(',')) {
    const cleaned = part.trim().toLowerCase();
    if (cleaned) {
      set.add(cleaned);
    }
  }
  return set;
}

function deriveConsultationRoomSlug(
  appointmentId: string,
  patientId: string,
  doctorUid: string
): string {
  const secretKey = process.env.JITSI_ROOM_HMAC_SECRET || RUNTIME_HMAC_SECRET;
  const digest = crypto
    .createHmac('sha256', secretKey)
    .update(`${appointmentId}:${patientId}:${doctorUid}`)
    .digest('hex')
    .slice(0, 24);
  return `sihat-consult-${digest}`;
}

function base64UrlEncode(input: string | Buffer): string {
  return Buffer.from(input)
    .toString('base64')
    .replace(/=/g, '')
    .replace(/\+/g, '-')
    .replace(/\//g, '_');
}

function signJaasJwtIfConfigured(params: {
  roomSlug: string;
  userId: string;
  displayName: string;
  email: string;
  isModerator: boolean;
}): { domain: string; roomName: string; jwt: string | null; securityMode: 'jaas_jwt' | 'server_hmac_room' } {
  const appId = (process.env.JAAS_APP_ID || '').trim();
  const keyId = (process.env.JAAS_KEY_ID || '').trim();
  const rawPrivateKey = (process.env.JAAS_PRIVATE_KEY || '').trim();

  if (appId && keyId && rawPrivateKey) {
    try {
      const normalizedKey = rawPrivateKey.replace(/\\n/g, '\n');
      const nowSec = Math.floor(Date.now() / 1000);
      const header = { alg: 'RS256', kid: keyId, typ: 'JWT' };
      const payload = {
        aud: 'jitsi',
        iss: 'chat',
        sub: appId,
        room: params.roomSlug,
        iat: nowSec,
        nbf: nowSec - 10,
        exp: nowSec + 2 * 60 * 60,
        context: {
          user: {
            id: params.userId,
            name: params.displayName,
            email: params.email,
            moderator: params.isModerator ? 'true' : 'false',
          },
          features: {
            recording: 'false',
            livestreaming: 'false',
            transcription: 'false',
            'outbound-call': 'false',
          },
        },
      };
      const encodedHeader = base64UrlEncode(JSON.stringify(header));
      const encodedPayload = base64UrlEncode(JSON.stringify(payload));
      const signingInput = `${encodedHeader}.${encodedPayload}`;
      const signer = crypto.createSign('RSA-SHA256');
      signer.update(signingInput);
      const signature = signer.sign(normalizedKey);
      const jwt = `${signingInput}.${base64UrlEncode(signature)}`;
      return {
        domain: '8x8.vc',
        roomName: `${appId}/${params.roomSlug}`,
        jwt,
        securityMode: 'jaas_jwt',
      };
    } catch {
      // Fall back to HMAC room mode if private key format is invalid
    }
  }

  return {
    domain: (process.env.JITSI_DOMAIN || 'meet.jit.si').trim() || 'meet.jit.si',
    roomName: params.roomSlug,
    jwt: null,
    securityMode: 'server_hmac_room',
  };
}

const projectId = loadFirebaseProjectId();
const adminApp = getApps().length > 0 ? getApps()[0] : initializeApp({ projectId });
const adminAuth = getAuth(adminApp);
const allowlistedAdminEmails = getAllowlistedAdminEmails();

async function startServer() {
  const app = express();
  app.use(express.json());

  app.get('/api/health', (_req, res) => {
    res.json({ ok: true, service: 'sihat-apke-jaib-me' });
  });

  app.post('/api/admin/verify-session', async (req, res) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({
        verified: false,
        error: 'Authorization Bearer token is required.',
      });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      res.status(401).json({
        verified: false,
        error: 'Empty Bearer token.',
      });
      return;
    }

    try {
      const decoded = await adminAuth.verifyIdToken(token);
      if (decoded.email_verified !== true || !decoded.email) {
        res.status(403).json({
          verified: false,
          error: 'A Google-verified email address is required for administrator access.',
        });
        return;
      }

      const email = decoded.email.toLowerCase();
      const serverAllowlistedAdmin = allowlistedAdminEmails.has(email);
      const isBootstrappedOwner = email === BOOTSTRAPPED_ADMIN_EMAIL;

      res.json({
        verified: true,
        uid: decoded.uid,
        email,
        emailVerified: true,
        serverAllowlistedAdmin,
        isBootstrappedOwner,
      });
    } catch {
      res.status(401).json({
        verified: false,
        error: 'Invalid or expired Firebase authentication token.',
      });
    }
  });

  app.post('/api/consultations/authorize', async (req, res) => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({
        authorized: false,
        error: 'Authentication Bearer token is required to join a consultation.',
      });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      res.status(401).json({
        authorized: false,
        error: 'Empty authentication token.',
      });
      return;
    }

    let decoded;
    try {
      decoded = await adminAuth.verifyIdToken(token);
    } catch {
      res.status(401).json({
        authorized: false,
        error: 'Invalid or expired Firebase authentication token.',
      });
      return;
    }

    const body = (req.body ?? {}) as Record<string, unknown>;
    const appointmentId = String(body.appointmentId ?? '').trim();
    const patientId = String(body.patientId ?? '').trim();
    const doctorUid = String(body.doctorUid ?? '').trim();
    const preferredDate = String(body.preferredDate ?? '').trim();
    const preferredSlot = String(body.preferredSlot ?? '').trim();
    const scheduledStartIso =
      typeof body.scheduledStartIso === 'string' ? body.scheduledStartIso.trim() : undefined;
    const scheduledEndIso =
      typeof body.scheduledEndIso === 'string' ? body.scheduledEndIso.trim() : undefined;
    const statusRaw = String(body.status ?? 'upcoming');
    const confirmationStatus = body.confirmationStatus === 'pending' ? 'pending' : 'confirmed';
    const isDemoProfile = Boolean(body.isDemoProfile);
    const displayName = String(
      body.displayName ?? decoded.name ?? decoded.email?.split('@')[0] ?? 'Participant'
    )
      .trim()
      .slice(0, 80);

    if (!SAFE_ID_REGEX.test(appointmentId) || !SAFE_ID_REGEX.test(patientId)) {
      res.status(400).json({
        authorized: false,
        error: 'Valid appointmentId and patientId are required.',
      });
      return;
    }

    if (isDemoProfile || !SAFE_ID_REGEX.test(doctorUid)) {
      res.status(403).json({
        authorized: false,
        error:
          'Live video consultations are restricted to confirmed appointments with an admin-verified doctor account.',
      });
      return;
    }

    const callerIsPatient = decoded.uid === patientId;
    const callerIsDoctor = decoded.uid === doctorUid;
    if (!callerIsPatient && !callerIsDoctor) {
      res.status(403).json({
        authorized: false,
        error: 'Forbidden: Only the scheduled patient or assigned doctor may enter this room.',
      });
      return;
    }

    const status =
      statusRaw === 'completed' ||
      statusRaw === 'cancelled' ||
      statusRaw === 'missed'
        ? statusRaw
        : 'upcoming';

    const evalResult = evaluateConsultationState(
      {
        status,
        confirmationStatus,
        doctorUid,
        isDemoProfile: false,
        preferredDate,
        preferredSlot,
        scheduledStartIso,
        scheduledEndIso,
      },
      null,
      Date.now()
    );

    if (!evalResult.canJoin) {
      res.status(403).json({
        authorized: false,
        reason: evalResult.reason,
        error:
          evalResult.reason === 'too_early'
            ? 'Consultation room is not open yet. Access opens 15 minutes before the scheduled start time.'
            : evalResult.reason === 'cancelled'
            ? 'This appointment has been cancelled.'
            : evalResult.reason === 'completed'
            ? 'This consultation has already been completed.'
            : evalResult.reason === 'missed'
            ? 'The scheduled consultation window has ended.'
            : 'Consultation access is currently unavailable.',
      });
      return;
    }

    const role: 'patient' | 'doctor' = callerIsDoctor ? 'doctor' : 'patient';
    const roomSlug = deriveConsultationRoomSlug(appointmentId, patientId, doctorUid);
    const jitsiConfig = signJaasJwtIfConfigured({
      roomSlug,
      userId: decoded.uid,
      displayName,
      email: decoded.email || '',
      isModerator: role === 'doctor',
    });

    res.json({
      authorized: true,
      domain: jitsiConfig.domain,
      roomName: jitsiConfig.roomName,
      jwt: jitsiConfig.jwt,
      role,
      displayName,
      recordingDisabled: true,
      securityMode: jitsiConfig.securityMode,
      windowStartIso: new Date(evalResult.window.windowOpenMs).toISOString(),
      windowEndIso: new Date(evalResult.window.windowCloseMs).toISOString(),
    });
  });

  const port = Number(process.env.PORT) || 3000;

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(port, '0.0.0.0', () => {
    console.log(`Sihat Apke Jaib Me server running on http://0.0.0.0:${port}`);
  });
}

void startServer();
