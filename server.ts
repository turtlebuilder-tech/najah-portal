import 'dotenv/config';
import express from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { createServer as createViteServer } from 'vite';
import { WebSocketServer, WebSocket } from 'ws';
import { GoogleGenAI, ThinkingLevel } from '@google/genai';
import nodemailer from 'nodemailer';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.DEFAULT_APP_PORT ? parseInt(process.env.DEFAULT_APP_PORT, 10) : 3000;

app.use(express.json({ limit: '15mb' }));

const TOKEN_TTL_MS = 24 * 60 * 60 * 1000;

const DATA_DIR = path.resolve(__dirname, '.najah-data');
const SNAPSHOT_FILE = path.resolve(DATA_DIR, 'portal-snapshot.json');
const STUDY_FILES_DIR = path.resolve(DATA_DIR, 'study-files');
const SESSION_SECRET_FILE = path.resolve(DATA_DIR, 'session-secret');

const loadOrCreateSessionSecret = (): string => {
  const fromEnv = (process.env.NAJAH_SESSION_SECRET || '').trim();
  if (fromEnv) return fromEnv;
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    if (fs.existsSync(SESSION_SECRET_FILE)) {
      const existing = fs.readFileSync(SESSION_SECRET_FILE, 'utf8').trim();
      if (existing.length >= 32) return existing;
    }
    const generated = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(SESSION_SECRET_FILE, generated, { mode: 0o600 });
    return generated;
  } catch {
    return crypto.randomBytes(32).toString('hex');
  }
};

const SESSION_SECRET = loadOrCreateSessionSecret();

type PortalRole = 'admin' | 'teacher' | 'committee' | 'student';

const ALLOWED_SYNC_MODULES = new Set([
  'admin',
  'teachers',
  'students',
  'committee_members',
  'fees',
  'fee_payments',
  'class_expenses',
  'fund_deposits',
  'finance_audit',
  'finance_adjustments',
  'teacher_finance',
  'rewards',
  'digital_badges',
  'point_requests',
  'core_nominations',
  'notices',
  'events',
  'gallery',
  'assignments',
  'study_materials',
  'schedule',
  'deadlines',
  'holidays',
  'certificates',
  'inquiries',
  'monthly_reports',
  'audit_logs',
  'committee_audit',
  'password_resets',
  'festival_milestones',
  'festival_registrations',
  'locked_modules',
  'system_alerts',
  'emergency_broadcast',
  'system_settings',
]);

const STUDENT_WRITABLE_MODULES = new Set([
  'events',
  'assignments',
  'study_materials',
  'festival_registrations',
  'point_requests',
  'core_nominations',
  'inquiries',
  'notices',
  'gallery',
  'password_resets',
  'system_alerts',
  'audit_logs',
  'students',
]);

const ADMIN_ONLY_SYNC_MODULES = new Set([
  'admin',
  'teachers',
  'committee_members',
  'fees',
  'fee_payments',
  'class_expenses',
  'fund_deposits',
  'finance_audit',
  'finance_adjustments',
  'teacher_finance',
  'system_settings',
  'emergency_broadcast',
  'locked_modules',
]);

interface StoredCredential {
  accountId: string;
  role: PortalRole;
  username?: string;
  phone?: string;
  rollNo?: string;
  passwordHash: string;
  passwordVersion: number;
  updatedAt: string;
}

interface StoredModuleEntry {
  version: number;
  updatedAt: string;
  value: unknown;
}

interface BearerSessionPayload {
  userId: string;
  role: PortalRole;
  name: string;
  username: string;
  designation?: string;
  exp: number;
}

function hashPasswordScrypt(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `scrypt$${salt}$${derived}`;
}

function verifyPasswordScrypt(password: string, storedHash: string): boolean {
  try {
    const parts = storedHash.split('$');
    if (parts.length !== 3 || parts[0] !== 'scrypt') return false;
    const salt = parts[1];
    const expectedHex = parts[2];
    const actualBuf = crypto.scryptSync(password, salt, 64);
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (actualBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(actualBuf, expectedBuf);
  } catch {
    return false;
  }
}

function signSessionToken(payload: BearerSessionPayload): string {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(encoded)
    .digest('base64url');
  return `${encoded}.${sig}`;
}

function verifySessionToken(token: string): BearerSessionPayload | null {
  try {
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto
      .createHmac('sha256', SESSION_SECRET)
      .update(encoded)
      .digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }
    const decoded = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as BearerSessionPayload;
    if (!decoded || typeof decoded.exp !== 'number' || Date.now() > decoded.exp) {
      return null;
    }
    return decoded;
  } catch {
    return null;
  }
}

function extractBearerCaller(req: express.Request): BearerSessionPayload | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  return verifySessionToken(token);
}

const ADMIN_ORIGINAL_EMAIL = 'turtlebuilder.tech@gmail.com';
const ADMIN_PUBLIC_CONTACT_EMAIL = 'chappicapik@gmail.com';

function stripPasswordsDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => stripPasswordsDeep(item));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === 'password') continue;
      out[k] = stripPasswordsDeep(v);
    }
    return out;
  }
  return value;
}

function sanitizeModuleForViewer(
  moduleKey: string,
  value: unknown,
  viewerRole?: PortalRole | null
): unknown {
  const stripped = stripPasswordsDeep(value);
  if (
    moduleKey === 'admin' &&
    stripped &&
    typeof stripped === 'object' &&
    !Array.isArray(stripped) &&
    viewerRole !== 'admin'
  ) {
    return {
      ...(stripped as Record<string, unknown>),
      email: ADMIN_PUBLIC_CONTACT_EMAIL,
    };
  }
  return stripped;
}

// In-Memory Backend Store for Real-Time Class Chat & Direct Messaging
interface ServerChatReadReceipt {
  userId: string;
  userName: string;
  role: PortalRole;
  readAt: string;
}

interface ServerChatMessage {
  id: string;
  senderId: string;
  senderName: string;
  senderRole: string;
  senderAvatar?: string;
  receiverId: string;
  receiverName?: string;
  threadStudentId?: string;
  message: string;
  timestamp: string;
  attachmentUrl?: string;
  reactions?: Record<string, string[]>;
  isPinned?: boolean;
  pinnedBy?: string;
  pinnedAt?: string;
  readBy?: ServerChatReadReceipt[];
  deletedBy?: string[];
  deletedForUsers?: string[];
}

interface SocketIdentity {
  userId: string;
  role: PortalRole;
}

interface ServerUserPresence {
  userId: string;
  role: PortalRole;
  status: 'online' | 'away';
  lastActiveAt: string;
  socketCount: number;
}

function isGroupChannelId(receiverId: string): boolean {
  return (
    receiverId === 'teacher-committee' ||
    receiverId === 'committee-admin' ||
    receiverId === 'committee-internal' ||
    receiverId === 'committee-desk'
  );
}

function isDeletedForIdentity(msg: ServerChatMessage, userId: string): boolean {
  return (
    (Array.isArray(msg.deletedBy) && msg.deletedBy.includes(userId)) ||
    (Array.isArray(msg.deletedForUsers) && msg.deletedForUsers.includes(userId))
  );
}

function isMessageVisibleToIdentity(msg: ServerChatMessage, identity?: SocketIdentity): boolean {
  if (!identity || !identity.userId) {
    return false;
  }
  const { userId, role } = identity;
  if (isDeletedForIdentity(msg, userId)) {
    return false;
  }
  if (msg.receiverId === 'teacher-committee') {
    return role === 'teacher' || role === 'committee';
  }
  if (msg.receiverId === 'committee-admin' || msg.receiverId === 'committee-internal') {
    return role === 'committee' || role === 'admin';
  }
  if (msg.receiverId === 'committee-desk') {
    return role === 'committee' || role === 'student';
  }
  if (msg.receiverId === 'all' || msg.receiverId === 'teacher-admin') {
    return false;
  }
  return msg.senderId === userId || msg.receiverId === userId;
}

function canRoleSendToChannel(receiverId: string, role?: string): boolean {
  if (!role) return false;
  if (receiverId === 'teacher-committee') return role === 'teacher' || role === 'committee';
  if (receiverId === 'committee-admin' || receiverId === 'committee-internal') {
    return role === 'committee' || role === 'admin';
  }
  if (receiverId === 'committee-desk') return role === 'student' || role === 'committee';
  if (receiverId === 'all' || receiverId === 'teacher-admin') return false;
  return true;
}

function canIdentityGlobalDeleteMessage(msg: ServerChatMessage, identity?: SocketIdentity): boolean {
  if (!identity || !isMessageVisibleToIdentity(msg, identity)) {
    return false;
  }
  const { role } = identity;
  if (msg.receiverId === 'committee-admin' || msg.receiverId === 'committee-internal') {
    return role === 'admin';
  }
  if (msg.receiverId === 'teacher-committee') {
    return role === 'teacher';
  }
  if (msg.receiverId === 'committee-desk') {
    return role === 'committee';
  }
  return role === 'admin' || role === 'teacher';
}

function canIdentityGlobalClearChannel(target: string, identity?: SocketIdentity): boolean {
  if (!identity) return false;
  const { role } = identity;
  if (target === 'committee-admin' || target === 'committee-internal') {
    return role === 'admin';
  }
  if (target === 'teacher-committee') {
    return role === 'teacher';
  }
  if (target === 'committee-desk') {
    return role === 'committee';
  }
  return role === 'admin' || role === 'teacher';
}

function filterMessagesForIdentity(
  list: ServerChatMessage[],
  identity?: SocketIdentity
): ServerChatMessage[] {
  if (!identity) return [];
  return list.filter((m) => isMessageVisibleToIdentity(m, identity));
}

function canIdentityPinMessage(msg: ServerChatMessage, identity?: SocketIdentity): boolean {
  if (!identity || !isMessageVisibleToIdentity(msg, identity)) {
    return false;
  }
  return true;
}

interface ServerStudentSnapshot {
  id: string;
  name: string;
  rollNo: string;
  avatar: string;
  department?: string;
}

interface ServerAttendanceRecord {
  id: string;
  date: string;
  studentId: string;
  status: 'present' | 'absent' | 'late' | 'excused';
}

interface ServerEmergencyBroadcast {
  active: boolean;
  id: string;
  title: string;
  message: string;
  activatedAt: string;
  activatedBy: string;
  updatedAt: string;
}

let portalStateVersion = 1;
let portalModulesStore: Record<string, StoredModuleEntry> = {};
let credentialsStore: Record<string, StoredCredential> = {};
let chatMessagesStore: ServerChatMessage[] = [];
let studentsSnapshotStore: ServerStudentSnapshot[] = [];
let attendanceSnapshotStore: ServerAttendanceRecord[] = [];
let emergencyBroadcastStore: ServerEmergencyBroadcast = {
  active: false,
  id: 'emergency-broadcast-singleton',
  title: 'Urgent 9th Batch Notice',
  message: 'All 9th Batch students please check this urgent announcement immediately.',
  activatedAt: '',
  activatedBy: 'Main Administrator',
  updatedAt: '',
};

let seedAccountsLoaded = false;

async function ensureSeedAccountsLoaded() {
  if (seedAccountsLoaded) return;
  seedAccountsLoaded = true;
  try {
    const mod = await import('./src/data/mockData.ts').catch(() => null);
    const seedAccountList: Array<Record<string, any>> = [];
    if (mod) {
      if (mod.INITIAL_ADMIN) seedAccountList.push(mod.INITIAL_ADMIN);
      if (mod.INITIAL_TEACHER) seedAccountList.push(mod.INITIAL_TEACHER);
      if (Array.isArray(mod.INITIAL_STUDENTS)) seedAccountList.push(...mod.INITIAL_STUDENTS);
      if (Array.isArray(mod.INITIAL_COMMITTEE_MEMBERS)) seedAccountList.push(...mod.INITIAL_COMMITTEE_MEMBERS);

      if (!portalModulesStore.admin && mod.INITIAL_ADMIN) {
        const adminSeed = stripPasswordsDeep(mod.INITIAL_ADMIN) as Record<string, any>;
        adminSeed.email = ADMIN_ORIGINAL_EMAIL;
        portalModulesStore.admin = {
          version: 1,
          updatedAt: new Date().toISOString(),
          value: adminSeed,
        };
      } else if (portalModulesStore.admin?.value && typeof portalModulesStore.admin.value === 'object') {
        const curAdmin = portalModulesStore.admin.value as Record<string, any>;
        let changed = false;
        if (!curAdmin.avatar || String(curAdmin.avatar).includes('unsplash.com')) {
          curAdmin.avatar = '/assets/aistudio/image_e9701267.png';
          changed = true;
        }
        if (
          !curAdmin.email ||
          curAdmin.email === 'admin@najah.portal' ||
          curAdmin.email === ADMIN_PUBLIC_CONTACT_EMAIL
        ) {
          curAdmin.email = ADMIN_ORIGINAL_EMAIL;
          changed = true;
        }
        if (changed) {
          portalModulesStore.admin.updatedAt = new Date().toISOString();
          schedulePersistSnapshot();
        }
      }
      if (!portalModulesStore.teachers && mod.INITIAL_TEACHER) {
        portalModulesStore.teachers = {
          version: 1,
          updatedAt: new Date().toISOString(),
          value: stripPasswordsDeep([mod.INITIAL_TEACHER]),
        };
      }
      if (!portalModulesStore.students && Array.isArray(mod.INITIAL_STUDENTS)) {
        portalModulesStore.students = {
          version: 1,
          updatedAt: new Date().toISOString(),
          value: stripPasswordsDeep(mod.INITIAL_STUDENTS),
        };
      }
      if (!portalModulesStore.committee_members && Array.isArray(mod.INITIAL_COMMITTEE_MEMBERS)) {
        portalModulesStore.committee_members = {
          version: 1,
          updatedAt: new Date().toISOString(),
          value: stripPasswordsDeep(mod.INITIAL_COMMITTEE_MEMBERS),
        };
      }
    }

    for (const acc of seedAccountList) {
      if (!acc?.id || !acc?.password || !acc?.role) continue;
      if (!credentialsStore[acc.id]) {
        credentialsStore[acc.id] = {
          accountId: String(acc.id),
          role: acc.role,
          username: acc.username ? String(acc.username) : undefined,
          phone: acc.phone ? String(acc.phone) : undefined,
          rollNo: acc.rollNo ? String(acc.rollNo) : undefined,
          passwordHash: hashPasswordScrypt(String(acc.password)),
          passwordVersion: 1,
          updatedAt: new Date().toISOString(),
        };
      }
    }
  } catch (err) {
    console.warn('[NAJAH Portal] Seed load fallback:', err);
  }
}

let persistTimer: NodeJS.Timeout | null = null;

function persistSnapshotToDiskNow() {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const payload = {
      version: portalStateVersion,
      modules: portalModulesStore,
      credentials: credentialsStore,
      chatMessages: chatMessagesStore,
      emergencyBroadcast: emergencyBroadcastStore,
      savedAt: new Date().toISOString(),
    };
    const tmpFile = `${SNAPSHOT_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(payload), 'utf8');
    fs.renameSync(tmpFile, SNAPSHOT_FILE);
  } catch (err) {
    console.error('[NAJAH Portal] Failed to persist snapshot:', err);
  }
}

function schedulePersistSnapshot() {
  if (persistTimer) clearTimeout(persistTimer);
  persistTimer = setTimeout(() => {
    persistTimer = null;
    persistSnapshotToDiskNow();
  }, 250);
}

function loadSnapshotFromDisk() {
  try {
    if (!fs.existsSync(SNAPSHOT_FILE)) return;
    const raw = fs.readFileSync(SNAPSHOT_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === 'object') {
      if (typeof parsed.version === 'number') portalStateVersion = parsed.version;
      if (parsed.modules && typeof parsed.modules === 'object') {
        portalModulesStore = parsed.modules;
      }
      if (parsed.credentials && typeof parsed.credentials === 'object') {
        credentialsStore = parsed.credentials;
      }
      if (Array.isArray(parsed.chatMessages)) {
        chatMessagesStore = parsed.chatMessages;
      }
      if (parsed.emergencyBroadcast && typeof parsed.emergencyBroadcast === 'object') {
        emergencyBroadcastStore = parsed.emergencyBroadcast;
      }
    }
  } catch (err) {
    console.warn('[NAJAH Portal] Could not load previous disk snapshot:', err);
  }
}

loadSnapshotFromDisk();

// Helper to normalize phone numbers & Indian 10-digit mobile numbers
function normalizePhone(phoneStr: string): string {
  return (phoneStr || '').replace(/[^0-9+]/g, '');
}

function extractIndianMobile10(phoneStr?: string | null): string {
  const digits = String(phoneStr || '').replace(/[^0-9]/g, '');
  if (!digits) return '';
  if (digits.length === 10) return digits;
  if (digits.length === 11 && digits.startsWith('0')) return digits.slice(1);
  if (digits.length >= 10) return digits.slice(-10);
  return digits;
}

function isRealEmailAddress(email?: string | null): boolean {
  const trimmed = String(email || '').trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (
    lower === 'no email' ||
    lower === 'no eamil' ||
    lower === 'no-email' ||
    lower === 'none' ||
    lower === 'n/a' ||
    lower === 'na' ||
    lower === 'nil' ||
    lower === 'null' ||
    lower === '-' ||
    lower === '--' ||
    lower.endsWith('@najah.portal')
  ) {
    return false;
  }
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed);
}

function maskEmailAddress(email: string): string {
  const [local, domain] = email.split('@');
  if (!local || !domain) return email;
  if (local.length <= 2) return `${local[0] || '*'}***@${domain}`;
  return `${local.slice(0, 2)}${'*'.repeat(Math.min(6, Math.max(2, local.length - 3)))}${local.slice(-1)}@${domain}`;
}

function maskIndianPhone(digits10: string): string {
  if (digits10.length !== 10) return digits10;
  return `+91 ******${digits10.slice(-4)}`;
}

function findAccountInStore(role: PortalRole, phoneOrUsername: string): Record<string, any> | null {
  const cleanInput = phoneOrUsername.trim();
  const cleanNorm = normalizePhone(cleanInput);
  const clean10 = extractIndianMobile10(cleanInput);

  if (role === 'admin') {
    const adminRec = portalModulesStore.admin?.value as Record<string, any> | undefined;
    if (!adminRec) return null;
    const validAdminPhone = normalizePhone(String(adminRec.phone || '+919740261698'));
    const validAdmin10 = extractIndianMobile10(validAdminPhone);
    const validAdminUser = String(adminRec.username || 'admin').toLowerCase();
    const matchUser = cleanInput.toLowerCase() === validAdminUser;
    const matchPhone =
      (clean10.length === 10 && validAdmin10 === clean10) ||
      (cleanNorm &&
        (cleanNorm === validAdminPhone ||
          validAdminPhone.endsWith(cleanNorm) ||
          cleanNorm.endsWith(validAdminPhone)));
    return matchUser || matchPhone ? adminRec : null;
  }

  if (role === 'teacher') {
    const list = (portalModulesStore.teachers?.value as Array<Record<string, any>>) || [];
    return (
      list.find((t) => {
        const teacherNorm = normalizePhone(String(t.phone || ''));
        const matchPhone =
          cleanNorm &&
          teacherNorm &&
          (teacherNorm === cleanNorm ||
            (cleanNorm.length >= 6 &&
              (teacherNorm.endsWith(cleanNorm) || cleanNorm.endsWith(teacherNorm))));
        const matchUser = t.username && String(t.username).toLowerCase() === cleanInput.toLowerCase();
        const matchEmail = t.email && String(t.email).toLowerCase() === cleanInput.toLowerCase();
        return matchUser || matchPhone || matchEmail;
      }) || null
    );
  }

  if (role === 'student') {
    const list = (portalModulesStore.students?.value as Array<Record<string, any>>) || [];
    return (
      list.find((s) => {
        const studentNorm = normalizePhone(String(s.phone || ''));
        const matchPhone =
          cleanNorm &&
          (studentNorm === cleanNorm ||
            (cleanNorm.length >= 6 &&
              (studentNorm.endsWith(cleanNorm) || cleanNorm.endsWith(studentNorm))));
        const matchUser = s.username && String(s.username).toLowerCase() === cleanInput.toLowerCase();
        const matchRoll = s.rollNo && String(s.rollNo).toUpperCase() === cleanInput.toUpperCase();
        return matchPhone || matchUser || matchRoll;
      }) || null
    );
  }

  if (role === 'committee') {
    const list = (portalModulesStore.committee_members?.value as Array<Record<string, any>>) || [];
    return (
      list.find((c) => {
        const memberNorm = normalizePhone(String(c.phone || ''));
        const matchPhone =
          cleanNorm &&
          memberNorm &&
          (memberNorm === cleanNorm ||
            memberNorm.endsWith(cleanNorm) ||
            cleanNorm.endsWith(memberNorm));
        const matchUser = c.username && String(c.username).toLowerCase() === cleanInput.toLowerCase();
        return matchUser || matchPhone;
      }) || null
    );
  }

  return null;
}

function updateCredentialByPhone(phoneInput: string, newPassword: string) {
  const norm = normalizePhone(phoneInput);
  const digits10 = extractIndianMobile10(phoneInput);
  const passwordHash = hashPasswordScrypt(newPassword);
  const nowIso = new Date().toISOString();
  let matchedAccountId: string | null = null;

  for (const [accId, cred] of Object.entries(credentialsStore)) {
    const credNorm = normalizePhone(cred.phone || '');
    const cred10 = extractIndianMobile10(cred.phone || '');
    if (
      (digits10.length === 10 && cred10 === digits10) ||
      (credNorm && (credNorm === norm || credNorm.endsWith(norm) || norm.endsWith(credNorm)))
    ) {
      credentialsStore[accId] = {
        ...cred,
        passwordHash,
        passwordVersion: (cred.passwordVersion || 1) + 1,
        updatedAt: nowIso,
      };
      matchedAccountId = accId;
    }
  }
  if (matchedAccountId) {
    schedulePersistSnapshot();
  }
  return matchedAccountId;
}

function updateCredentialsByAccountIds(accountIds: string[], newPassword: string): string[] {
  const passwordHash = hashPasswordScrypt(newPassword);
  const nowIso = new Date().toISOString();
  const updatedIds: string[] = [];

  for (const accId of accountIds) {
    const existing = credentialsStore[accId];
    if (!existing) continue;
    const nextVersion = (existing.passwordVersion || 1) + 1;
    credentialsStore[accId] = {
      ...existing,
      passwordHash,
      passwordVersion: nextVersion,
      updatedAt: nowIso,
    };
    updatedIds.push(accId);
  }

  if (updatedIds.length > 0) {
    schedulePersistSnapshot();
  }
  return updatedIds;
}

function computeServerTopStreaks(limit = 5) {
  const entries = studentsSnapshotStore.map((student) => {
    const recs = attendanceSnapshotStore
      .filter((r) => r.studentId === student.id)
      .slice()
      .sort((a, b) => a.date.localeCompare(b.date));

    const byDate = new Map<string, ServerAttendanceRecord>();
    for (const r of recs) byDate.set(r.date, r);
    const chronological = Array.from(byDate.values()).sort((a, b) =>
      a.date.localeCompare(b.date)
    );

    let longestStreak = 0;
    let running = 0;
    const streakByDate = new Map<string, number>();

    for (const r of chronological) {
      if (r.status === 'present') {
        running += 1;
        streakByDate.set(r.date, running);
        if (running > longestStreak) longestStreak = running;
      } else {
        running = 0;
      }
    }

    const latest = chronological[chronological.length - 1] || null;
    const currentStreak =
      latest && latest.status === 'present' ? streakByDate.get(latest.date) || 0 : 0;
    const totalRecorded = chronological.length;
    const presentCount = chronological.filter((r) => r.status === 'present').length;
    const attendanceRate =
      totalRecorded > 0 ? Math.round((presentCount / totalRecorded) * 100) : 0;

    return {
      student,
      rank: 0,
      currentStreak,
      longestStreak,
      presentCount,
      totalRecorded,
      attendanceRate,
    };
  });

  entries.sort((a, b) => {
    if (b.currentStreak !== a.currentStreak) return b.currentStreak - a.currentStreak;
    if (b.longestStreak !== a.longestStreak) return b.longestStreak - a.longestStreak;
    if (b.presentCount !== a.presentCount) return b.presentCount - a.presentCount;
    return a.student.name.localeCompare(b.student.name);
  });

  const allRanked = entries.map((entry, idx) => ({ ...entry, rank: idx + 1 }));
  return {
    topEntries: allRanked.slice(0, limit),
    allRanked,
  };
}

// In-Memory Backend Store for Password Recovery OTPs (Email + Indian +91 SMS)
interface BackendOTPRecord {
  lookupKey: string;
  accountIds: string[];
  deliveryChannel: 'email' | 'sms';
  deliveryTarget: string;
  maskedTarget: string;
  code: string;
  expiresAt: number;
  attempts: number;
  createdAt: number;
}

const otpStore = new Map<string, BackendOTPRecord>();

interface ResolvedRecoveryTarget {
  lookupKey: string;
  accountIds: string[];
  recipientName: string;
  deliveryChannel: 'email' | 'sms';
  deliveryTarget: string;
  maskedTarget: string;
  suspended?: boolean;
}

function resolveRecoveryTarget(identifierRaw: string): ResolvedRecoveryTarget | null {
  const clean = identifierRaw.trim();
  if (!clean) return null;

  const studentsList = (portalModulesStore.students?.value as Array<Record<string, any>>) || [];
  const committeeList = (portalModulesStore.committee_members?.value as Array<Record<string, any>>) || [];
  const teachersList = (portalModulesStore.teachers?.value as Array<Record<string, any>>) || [];

  let studentMatch: Record<string, any> | undefined;
  let committeeMatch: Record<string, any> | undefined;
  let teacherMatch: Record<string, any> | undefined;

  if (clean.includes('@')) {
    const emailLower = clean.toLowerCase();
    // Never look up @najah.portal internal committee placeholder addresses
    if (emailLower.endsWith('@najah.portal')) {
      return null;
    }
    studentMatch = studentsList.find(
      (s) => isRealEmailAddress(s.email) && String(s.email).trim().toLowerCase() === emailLower
    );
    if (!studentMatch) {
      committeeMatch = committeeList.find(
        (c) => isRealEmailAddress(c.email) && String(c.email).trim().toLowerCase() === emailLower
      );
      if (!committeeMatch) {
        teacherMatch = teachersList.find(
          (t) => isRealEmailAddress(t.email) && String(t.email).trim().toLowerCase() === emailLower
        );
      }
    }
  } else {
    const digits10 = extractIndianMobile10(clean);
    if (digits10.length !== 10) return null;

    studentMatch = studentsList.find((s) => extractIndianMobile10(s.phone) === digits10);
    committeeMatch = committeeList.find((c) => extractIndianMobile10(c.phone) === digits10);

    // Cross-reference Committee officer against Admin Student Directory by username or name
    if (!studentMatch && committeeMatch) {
      const cUser = String(committeeMatch.username || '').trim().toLowerCase();
      const cName = String(committeeMatch.name || '').trim().toLowerCase();
      studentMatch = studentsList.find(
        (s) =>
          (cUser && String(s.username || '').trim().toLowerCase() === cUser) ||
          (cName && String(s.name || '').trim().toLowerCase() === cName)
      );
    }

    if (!committeeMatch && studentMatch) {
      const sUser = String(studentMatch.username || '').trim().toLowerCase();
      const sName = String(studentMatch.name || '').trim().toLowerCase();
      committeeMatch = committeeList.find(
        (c) =>
          extractIndianMobile10(c.phone) === digits10 ||
          (sUser && String(c.username || '').trim().toLowerCase() === sUser) ||
          (sName && String(c.name || '').trim().toLowerCase() === sName)
      );
    }

    if (!studentMatch && !committeeMatch) {
      teacherMatch = teachersList.find((t) => extractIndianMobile10(t.phone) === digits10);
    }
  }

  // If matched via Gmail in student list, also find linked committee record so password resets both
  if (studentMatch && !committeeMatch) {
    const s10 = extractIndianMobile10(studentMatch.phone);
    const sUser = String(studentMatch.username || '').trim().toLowerCase();
    const sName = String(studentMatch.name || '').trim().toLowerCase();
    committeeMatch = committeeList.find(
      (c) =>
        (s10.length === 10 && extractIndianMobile10(c.phone) === s10) ||
        (sUser && String(c.username || '').trim().toLowerCase() === sUser) ||
        (sName && String(c.name || '').trim().toLowerCase() === sName)
    );
  }

  if (!studentMatch && !committeeMatch && !teacherMatch) {
    return null;
  }

  if (studentMatch && (studentMatch.isSuspended || studentMatch.status === 'suspended')) {
    return {
      lookupKey: String(studentMatch.id),
      accountIds: [String(studentMatch.id)],
      recipientName: String(studentMatch.name || 'Student'),
      deliveryChannel: 'sms',
      deliveryTarget: '',
      maskedTarget: '',
      suspended: true,
    };
  }

  const accountIds = Array.from(
    new Set(
      [studentMatch?.id, committeeMatch?.id, teacherMatch?.id]
        .filter(Boolean)
        .map((id) => String(id))
    )
  );
  const lookupKey = accountIds.slice().sort().join('|');
  const recipientName = String(
    studentMatch?.name || committeeMatch?.name || teacherMatch?.name || 'Member'
  );

  // Rule: Prefer student directory Gmail/email if present; ignore @najah.portal committee emails;
  // otherwise send SMS to registered Indian +91 10-digit phone number.
  const directoryEmail = studentMatch && isRealEmailAddress(studentMatch.email)
    ? String(studentMatch.email).trim()
    : !studentMatch && committeeMatch && isRealEmailAddress(committeeMatch.email)
    ? String(committeeMatch.email).trim()
    : teacherMatch && isRealEmailAddress(teacherMatch.email)
    ? String(teacherMatch.email).trim()
    : '';

  if (directoryEmail) {
    return {
      lookupKey,
      accountIds,
      recipientName,
      deliveryChannel: 'email',
      deliveryTarget: directoryEmail,
      maskedTarget: maskEmailAddress(directoryEmail),
    };
  }

  const phone10 = extractIndianMobile10(
    studentMatch?.phone || committeeMatch?.phone || teacherMatch?.phone || ''
  );
  if (phone10.length !== 10) {
    return null;
  }

  return {
    lookupKey,
    accountIds,
    recipientName,
    deliveryChannel: 'sms',
    deliveryTarget: `+91${phone10}`,
    maskedTarget: maskIndianPhone(phone10),
  };
}

function cleanSecretValue(raw?: string): string {
  return (raw || '')
    .replace(/[\u200B-\u200D\uFEFF]/g, '')
    .trim()
    .replace(/^["']+|["']+$/g, '')
    .trim();
}

function resolveGmailUserFromEnv(): string {
  const explicitUser = cleanSecretValue(process.env.GMAIL_USER);
  if (explicitUser) {
    return explicitUser.includes('@') ? explicitUser : `${explicitUser}@gmail.com`;
  }
  const providerVal = cleanSecretValue(process.env.EMAIL_PROVIDER);
  if (providerVal.includes('@')) {
    return providerVal;
  }
  return '';
}

function normalizeE164FromNumber(raw?: string): string {
  const cleaned = cleanSecretValue(raw).replace(/[\s()-]+/g, '');
  if (!cleaned) return '';
  if (cleaned.startsWith('+')) return `+${cleaned.slice(1).replace(/\D/g, '')}`;
  const digits = cleaned.replace(/\D/g, '');
  if (digits.length === 10) return `+91${digits}`;
  return digits ? `+${digits}` : '';
}

function stripOuterParens(val: string): string {
  return val.startsWith('(') && val.endsWith(')') && val.length > 2 ? val.slice(1, -1).trim() : val;
}

function escapeHtmlForEmail(str: string): string {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function isSmtpAuthRejectedError(err: unknown): boolean {
  const e = err as { code?: string; responseCode?: number; message?: string; response?: string } | undefined;
  if (!e) return false;
  if (e.code === 'EAUTH' || e.responseCode === 535) return true;
  const combined = `${e.message || ''} ${e.response || ''}`;
  return /535-5\.7\.8|Invalid login|Username and Password not accepted|BadCredentials/i.test(combined);
}

function getGmailCredentialHint(): string {
  const rawUser = resolveGmailUserFromEnv();
  const rawPass = cleanSecretValue(process.env.GMAIL_APP_PASSWORD).replace(/[\s-]+/g, '');
  if (!rawUser.includes('@')) {
    return 'GMAIL_USER does not look like a full email address (expected e.g. yourname@gmail.com).';
  }
  if (!/^[a-z]{16}$/i.test(rawPass)) {
    return 'The saved GMAIL_APP_PASSWORD is not a 16-letter Google App Password (it looks like a regular password). Google blocks regular passwords on SMTP.';
  }
  return 'Make sure the 16-letter GMAIL_APP_PASSWORD was created under the exact same Google account as GMAIL_USER and has not been revoked.';
}

function resolveResendFromAddress(resendFromEnv: string, smtpFromEnv: string): string {
  if (resendFromEnv) {
    return resendFromEnv;
  }
  const lowerSmtpFrom = smtpFromEnv.toLowerCase();
  if (
    smtpFromEnv &&
    !lowerSmtpFrom.includes('@gmail.com') &&
    !lowerSmtpFrom.includes('@najah.portal')
  ) {
    return smtpFromEnv;
  }
  return 'NAJAH 9th Batch Portal <onboarding@resend.dev>';
}

type EmailProviderId = 'resend' | 'gmail' | 'smtp';

function resolveEmailProviderOrder(rawPreference: string): EmailProviderId[] {
  const pref = rawPreference.toLowerCase();
  if (pref === 'resend') return ['resend'];
  if (pref === 'gmail' || pref.includes('@gmail.com')) return ['gmail', 'smtp', 'resend'];
  if (pref === 'smtp' || pref.includes('@')) return ['smtp', 'gmail', 'resend'];
  // 'auto' or unset: prioritize Resend HTTP API first, preserving Gmail & SMTP as intact fallbacks
  return ['resend', 'gmail', 'smtp'];
}

async function sendViaResendApi(params: {
  resendApiKey: string;
  fromAddress: string;
  toEmail: string;
  subject: string;
  textBody: string;
  htmlBody: string;
}): Promise<void> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${params.resendApiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: params.fromAddress,
        to: [params.toEmail],
        subject: params.subject,
        text: params.textBody,
        html: params.htmlBody,
      }),
    });

    if (r.ok) {
      return;
    }

    const rawText = await r.text().catch(() => '');
    let apiMessage = rawText;
    try {
      const parsed = JSON.parse(rawText) as { message?: string; name?: string };
      if (parsed?.message) {
        apiMessage = parsed.message;
      }
    } catch {
      // Keep plain text fallback if response isn't JSON
    }

    const isDomainOrTestingRestriction =
      r.status === 422 ||
      (r.status === 403 && /domain|verify|testing emails|only send|onboarding@resend\.dev/i.test(apiMessage));

    if (isDomainOrTestingRestriction) {
      const domainErr = new Error(apiMessage || 'Resend sender domain or sandbox restriction') as Error & {
        code?: string;
        providerMessage?: string;
      };
      domainErr.code = 'RESEND_DOMAIN_ERROR';
      domainErr.providerMessage = apiMessage;
      throw domainErr;
    }

    if (r.status === 401 || r.status === 403) {
      const authErr = new Error('RESEND_AUTH_FAILED') as Error & {
        code?: string;
        providerMessage?: string;
      };
      authErr.code = 'RESEND_AUTH_FAILED';
      authErr.providerMessage = apiMessage;
      throw authErr;
    }

    throw new Error(`Resend email delivery failed (HTTP ${r.status}): ${apiMessage || r.statusText}`);
  } finally {
    clearTimeout(timer);
  }
}

async function sendOtpViaEmail(
  toEmail: string,
  otpCode: string,
  recipientName: string
): Promise<void> {
  const gmailUser = resolveGmailUserFromEnv();
  const gmailAppPassword = cleanSecretValue(process.env.GMAIL_APP_PASSWORD).replace(/[\s-]+/g, '');
  const smtpHost = cleanSecretValue(process.env.SMTP_HOST);
  const smtpPort = parseInt(cleanSecretValue(process.env.SMTP_PORT) || '587', 10);
  const smtpUser = cleanSecretValue(process.env.SMTP_USER);
  const smtpPass = cleanSecretValue(process.env.SMTP_PASS);
  const smtpFrom = cleanSecretValue(process.env.SMTP_FROM);
  const resendApiKey = cleanSecretValue(process.env.RESEND_API_KEY);
  const resendFrom = resolveResendFromAddress(cleanSecretValue(process.env.RESEND_FROM), smtpFrom);
  const providerOrder = resolveEmailProviderOrder(cleanSecretValue(process.env.EMAIL_PROVIDER));

  const smtpFromAddress =
    smtpFrom ||
    gmailUser ||
    smtpUser ||
    'NAJAH 9th Batch Portal <no-reply@najah.portal>';

  const safeName = escapeHtmlForEmail(recipientName || 'Student');
  const subject = 'NAJAH Portal — Password Reset Verification Code';
  const textBody = `Hello ${recipientName},\n\nYour NAJAH 9th Batch Portal password reset verification code is: ${otpCode}\n\nThis 6-digit code expires in 5 minutes. If you did not request a password reset, please ignore this email.\n`;
  const htmlBody = `
    <div style="font-family:system-ui,-apple-system,sans-serif;max-width:480px;margin:0 auto;padding:24px;border:1px solid #e2e8f0;border-radius:16px;background:#ffffff;color:#0f172a;">
      <h2 style="margin:0 0 8px;color:#086a7e;">NAJAH 9th Batch Portal</h2>
      <p style="margin:0 0 16px;font-size:14px;color:#334155;">Hello <strong>${safeName}</strong>,</p>
      <p style="margin:0 0 16px;font-size:14px;color:#334155;">Use this 6-digit verification code to reset your portal password:</p>
      <div style="text-align:center;padding:16px;background:#f0fdfa;border:1px solid #99f6e4;border-radius:12px;margin-bottom:16px;">
        <span style="font-size:28px;font-weight:800;letter-spacing:6px;color:#0f766e;">${otpCode}</span>
      </div>
      <p style="margin:0;font-size:12px;color:#64748b;">This code expires in 5 minutes.</p>
    </div>
  `;

  let configuredProviderCount = 0;
  let lastAuthError: Error | null = null;
  let lastDeliveryError: Error | null = null;

  for (const provider of providerOrder) {
    if (provider === 'resend' && resendApiKey) {
      configuredProviderCount += 1;
      try {
        await sendViaResendApi({
          resendApiKey,
          fromAddress: resendFrom,
          toEmail,
          subject,
          textBody,
          htmlBody,
        });
        return;
      } catch (err: unknown) {
        const typed = err as (Error & { code?: string }) | undefined;
        if (typed?.code === 'RESEND_AUTH_FAILED' || typed?.code === 'RESEND_DOMAIN_ERROR') {
          if (!lastAuthError) lastAuthError = typed;
        } else {
          lastDeliveryError = typed instanceof Error ? typed : new Error('Resend email delivery failed');
        }
      }
      continue;
    }

    if (provider === 'gmail' && gmailUser && gmailAppPassword) {
      configuredProviderCount += 1;
      try {
        const transporter = nodemailer.createTransport({
          host: 'smtp.gmail.com',
          port: 465,
          secure: true,
          auth: { user: gmailUser, pass: gmailAppPassword },
        });
        await transporter.sendMail({
          from: smtpFromAddress,
          to: toEmail,
          subject,
          text: textBody,
          html: htmlBody,
        });
        return;
      } catch (err: unknown) {
        if (isSmtpAuthRejectedError(err)) {
          const authErr = new Error('EMAIL_AUTH_FAILED');
          (authErr as Error & { code?: string }).code = 'EMAIL_AUTH_FAILED';
          if (!lastAuthError) lastAuthError = authErr;
        } else {
          lastDeliveryError = err instanceof Error ? err : new Error('Gmail SMTP delivery failed');
        }
      }
      continue;
    }

    if (provider === 'smtp' && smtpHost && smtpUser && smtpPass) {
      configuredProviderCount += 1;
      try {
        const transporter = nodemailer.createTransport({
          host: smtpHost,
          port: Number.isFinite(smtpPort) ? smtpPort : 587,
          secure: smtpPort === 465,
          auth: { user: smtpUser, pass: smtpPass },
        });
        await transporter.sendMail({
          from: smtpFromAddress,
          to: toEmail,
          subject,
          text: textBody,
          html: htmlBody,
        });
        return;
      } catch (err: unknown) {
        if (isSmtpAuthRejectedError(err)) {
          const authErr = new Error('EMAIL_AUTH_FAILED');
          (authErr as Error & { code?: string }).code = 'EMAIL_AUTH_FAILED';
          if (!lastAuthError) lastAuthError = authErr;
        } else {
          lastDeliveryError = err instanceof Error ? err : new Error('SMTP delivery failed');
        }
      }
    }
  }

  if (configuredProviderCount === 0) {
    const configErr = new Error('EMAIL_NOT_CONFIGURED');
    (configErr as Error & { code?: string }).code = 'EMAIL_NOT_CONFIGURED';
    throw configErr;
  }

  if (lastAuthError) {
    throw lastAuthError;
  }
  throw lastDeliveryError || new Error('Email delivery failed');
}

interface SmsProviderConfig {
  twilioSid: string;
  twilioToken: string;
  twilioFrom: string;
  fast2SmsKey: string;
}

function readSmsProviderConfig(): SmsProviderConfig {
  return {
    twilioSid: cleanSecretValue(process.env.TWILIO_ACCOUNT_SID),
    twilioToken: stripOuterParens(cleanSecretValue(process.env.TWILIO_AUTH_TOKEN)),
    twilioFrom: normalizeE164FromNumber(process.env.TWILIO_PHONE_NUMBER),
    fast2SmsKey: cleanSecretValue(process.env.FAST2SMS_API_KEY),
  };
}

function isSmsProviderConfigured(cfg: SmsProviderConfig = readSmsProviderConfig()): boolean {
  return Boolean((cfg.twilioSid && cfg.twilioToken && cfg.twilioFrom) || cfg.fast2SmsKey);
}

async function sendPortalSms(
  e164Phone: string,
  smsText: string
): Promise<'twilio' | 'fast2sms'> {
  const { twilioSid, twilioToken, twilioFrom, fast2SmsKey } = readSmsProviderConfig();
  const digits10 = extractIndianMobile10(e164Phone);
  const normalizedE164 = digits10.length === 10 ? `+91${digits10}` : e164Phone.trim();

  if (twilioSid && twilioToken && twilioFrom) {
    const endpoint = `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(twilioSid)}/Messages.json`;
    const authHeader = Buffer.from(`${twilioSid}:${twilioToken}`).toString('base64');
    const body = new URLSearchParams({
      To: normalizedE164,
      From: twilioFrom,
      Body: smsText,
    });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const r = await fetch(endpoint, {
        method: 'POST',
        signal: controller.signal,
        headers: {
          Authorization: `Basic ${authHeader}`,
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: body.toString(),
      });
      if (!r.ok) {
        const errText = await r.text().catch(() => '');
        if (r.status === 401 || r.status === 403) {
          const authErr = new Error('SMS_AUTH_FAILED');
          (authErr as Error & { code?: string }).code = 'SMS_AUTH_FAILED';
          throw authErr;
        }
        let parsedMsg = errText;
        try {
          const errJson = JSON.parse(errText) as { message?: string; code?: number };
          if (errJson?.message) {
            parsedMsg = errJson.code ? `${errJson.message} (Twilio ${errJson.code})` : errJson.message;
          }
        } catch {
          // Keep plain text fallback
        }
        throw new Error(`Twilio SMS delivery failed: ${parsedMsg || r.statusText}`);
      }
      return 'twilio';
    } finally {
      clearTimeout(timer);
    }
  }

  if (fast2SmsKey) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 10_000);
    try {
      const r = await fetch('https://www.fast2sms.com/dev/bulkV2', {
        method: 'POST',
        signal: controller.signal,
        headers: {
          authorization: fast2SmsKey,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          route: 'q',
          message: smsText,
          language: 'english',
          flash: 0,
          numbers: digits10,
        }),
      });
      const data = (await r.json().catch(() => ({}))) as { return?: boolean; message?: string | string[] };
      if (!r.ok || data.return === false) {
        if (r.status === 401 || r.status === 403) {
          const authErr = new Error('SMS_AUTH_FAILED');
          (authErr as Error & { code?: string }).code = 'SMS_AUTH_FAILED';
          throw authErr;
        }
        throw new Error(`Fast2SMS delivery failed: ${JSON.stringify(data.message || r.statusText)}`);
      }
      return 'fast2sms';
    } finally {
      clearTimeout(timer);
    }
  }

  const configErr = new Error('SMS_NOT_CONFIGURED');
  (configErr as Error & { code?: string }).code = 'SMS_NOT_CONFIGURED';
  throw configErr;
}

async function sendOtpViaSms(e164Phone: string, otpCode: string): Promise<void> {
  const smsText = `NAJAH 9th Batch Portal: Your password reset verification code is ${otpCode}. Valid for 5 minutes.`;
  await sendPortalSms(e164Phone, smsText);
}

interface EmergencySmsDispatchResult {
  success: boolean;
  provider?: 'twilio' | 'fast2sms';
  totalRecipients: number;
  sentCount: number;
  failedCount: number;
  requiresProviderSetup?: boolean;
  message: string;
}

async function dispatchEmergencySmsBroadcast(
  rawTitle: string,
  rawMessage: string
): Promise<EmergencySmsDispatchResult> {
  const studentsList = (portalModulesStore.students?.value as Array<Record<string, any>>) || [];
  const recipientSet = new Set<string>();
  for (const s of studentsList) {
    if (!s || s.isSuspended || s.status === 'suspended') continue;
    const digits10 = extractIndianMobile10(String(s.phone || ''));
    if (digits10.length === 10) {
      recipientSet.add(`+91${digits10}`);
    }
  }
  const recipients = Array.from(recipientSet);
  if (recipients.length === 0) {
    return {
      success: false,
      totalRecipients: 0,
      sentCount: 0,
      failedCount: 0,
      message: 'No active student +91 mobile numbers found in the directory.',
    };
  }

  const smsConfig = readSmsProviderConfig();
  if (!isSmsProviderConfigured(smsConfig)) {
    return {
      success: false,
      totalRecipients: recipients.length,
      sentCount: 0,
      failedCount: recipients.length,
      requiresProviderSetup: true,
      message: `Prepared emergency alert for ${recipients.length} student mobile numbers, but Twilio SMS is not configured on the server yet. Add TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_PHONE_NUMBER in AI Studio Secrets.`,
    };
  }

  const cleanTitle = rawTitle.replace(/\s+/g, ' ').trim().slice(0, 80) || 'Urgent NAJAH Alert';
  const cleanMsg = rawMessage.replace(/\s+/g, ' ').trim().slice(0, 200) || 'Please check the NAJAH Portal immediately.';
  const smsBody = `[NAJAH URGENT] ${cleanTitle}: ${cleanMsg}`;

  let sentCount = 0;
  let failedCount = 0;
  let usedProvider: 'twilio' | 'fast2sms' | undefined;
  let authFailed = false;

  const BATCH_SIZE = 5;
  for (let i = 0; i < recipients.length; i += BATCH_SIZE) {
    const batch = recipients.slice(i, i + BATCH_SIZE);
    const settled = await Promise.allSettled(
      batch.map(async (phone) => {
        const provider = await sendPortalSms(phone, smsBody);
        usedProvider = provider;
      })
    );
    for (const item of settled) {
      if (item.status === 'fulfilled') {
        sentCount += 1;
      } else {
        failedCount += 1;
        const code = (item.reason as { code?: string } | undefined)?.code;
        if (code === 'SMS_AUTH_FAILED') {
          authFailed = true;
        }
      }
    }
    if (authFailed && sentCount === 0) {
      break;
    }
  }

  if (authFailed && sentCount === 0) {
    return {
      success: false,
      totalRecipients: recipients.length,
      sentCount: 0,
      failedCount: recipients.length,
      requiresProviderSetup: true,
      message:
        'Twilio / SMS provider rejected the configured API credentials. Verify TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_PHONE_NUMBER in Settings → Secrets.',
    };
  }

  if (sentCount === 0) {
    return {
      success: false,
      provider: usedProvider,
      totalRecipients: recipients.length,
      sentCount: 0,
      failedCount,
      message: 'Emergency SMS alert could not be delivered to student phones. Verify your Twilio sender number and trial verification settings.',
    };
  }

  return {
    success: true,
    provider: usedProvider || 'twilio',
    totalRecipients: recipients.length,
    sentCount,
    failedCount,
    message:
      failedCount > 0
        ? `Emergency SMS delivered to ${sentCount}/${recipients.length} student numbers (${failedCount} failed).`
        : `Emergency SMS delivered via ${(usedProvider || 'twilio').toUpperCase()} to ${sentCount} student mobile numbers.`,
  };
}

const otpIpThrottleMap = new Map<string, number[]>();

// 1. Request Secure Password Recovery OTP (Email if in Student Directory, else Indian +91 SMS)
app.post('/api/auth/otp/request', async (req, res) => {
  try {
    await ensureSeedAccountsLoaded();
    const callerIp = String(req.ip || req.socket?.remoteAddress || 'unknown');
    const nowTs = Date.now();
    const recentIpHits = (otpIpThrottleMap.get(callerIp) || []).filter((ts) => nowTs - ts < 15 * 60 * 1000);
    if (recentIpHits.length >= 12) {
      return res.status(429).json({
        success: false,
        message: 'Too many verification code requests from this network. Please try again in 15 minutes.',
      });
    }

    const rawIdentifier =
      typeof req.body?.identifier === 'string'
        ? req.body.identifier
        : typeof req.body?.phone === 'string'
        ? req.body.phone
        : '';

    if (!rawIdentifier.trim()) {
      return res.status(400).json({
        success: false,
        message: 'Please enter your registered email address or +91 10-digit phone number.',
      });
    }

    const resolved = resolveRecoveryTarget(rawIdentifier);
    if (!resolved) {
      return res.status(404).json({
        success: false,
        message:
          'No matching Student or Committee account found in the student directory. Enter your Gmail or 10-digit +91 phone number.',
      });
    }

    if (resolved.suspended) {
      return res.status(403).json({
        success: false,
        message: 'This account is suspended. Password recovery is unavailable.',
      });
    }

    const existing = otpStore.get(resolved.lookupKey);
    if (existing && Date.now() - existing.createdAt < 30000) {
      return res.status(429).json({
        success: false,
        message: 'Please wait at least 30 seconds before requesting another verification code.',
      });
    }

    recentIpHits.push(nowTs);
    otpIpThrottleMap.set(callerIp, recentIpHits);

    const code = crypto.randomInt(100000, 1000000).toString();
    const expiresAt = Date.now() + 5 * 60 * 1000;

    otpStore.set(resolved.lookupKey, {
      lookupKey: resolved.lookupKey,
      accountIds: resolved.accountIds,
      deliveryChannel: resolved.deliveryChannel,
      deliveryTarget: resolved.deliveryTarget,
      maskedTarget: resolved.maskedTarget,
      code,
      expiresAt,
      attempts: 0,
      createdAt: Date.now(),
    });

    try {
      if (resolved.deliveryChannel === 'email') {
        await sendOtpViaEmail(resolved.deliveryTarget, code, resolved.recipientName);
      } else {
        await sendOtpViaSms(resolved.deliveryTarget, code);
      }
    } catch (sendErr: any) {
      otpStore.delete(resolved.lookupKey);
      const errCode = sendErr?.code;
      if (errCode === 'EMAIL_NOT_CONFIGURED') {
        return res.status(503).json({
          success: false,
          deliveryChannel: 'email',
          maskedTarget: resolved.maskedTarget,
          requiresProviderSetup: true,
          message: `Verified account for ${resolved.maskedTarget}, but real email delivery is not configured on the server yet. Add RESEND_API_KEY (and RESEND_FROM for verified domain sending) or GMAIL_USER + GMAIL_APP_PASSWORD in AI Studio Secrets.`,
        });
      }
      if (errCode === 'RESEND_AUTH_FAILED') {
        return res.status(503).json({
          success: false,
          deliveryChannel: 'email',
          maskedTarget: resolved.maskedTarget,
          requiresProviderSetup: true,
          message: `Resend API rejected RESEND_API_KEY (HTTP 401/403). Verify RESEND_API_KEY in AI Studio Secrets, or contact Admin (+91 9740261698).`,
        });
      }
      if (errCode === 'RESEND_DOMAIN_ERROR') {
        return res.status(503).json({
          success: false,
          deliveryChannel: 'email',
          maskedTarget: resolved.maskedTarget,
          requiresProviderSetup: true,
          message: `Resend blocked the sender or recipient domain. Verify your sending domain in Resend and set RESEND_FROM (e.g. NAJAH Portal <noreply@yourdomain.com>) in AI Studio Secrets, or contact Admin (+91 9740261698).`,
        });
      }
      if (errCode === 'EMAIL_AUTH_FAILED') {
        const hint = getGmailCredentialHint();
        return res.status(503).json({
          success: false,
          deliveryChannel: 'email',
          maskedTarget: resolved.maskedTarget,
          requiresProviderSetup: true,
          message: `Gmail login rejected (535-5.7.8). ${hint} Alternatively, set RESEND_API_KEY in Settings → Secrets, or contact Admin (+91 9740261698) to reset your password.`,
        });
      }
      if (errCode === 'SMS_NOT_CONFIGURED') {
        return res.status(503).json({
          success: false,
          deliveryChannel: 'sms',
          maskedTarget: resolved.maskedTarget,
          requiresProviderSetup: true,
          message: `No email on file — verified Indian mobile ${resolved.maskedTarget}, but real SMS delivery is not configured on the server yet. Add TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_PHONE_NUMBER (or FAST2SMS_API_KEY) in AI Studio Secrets.`,
        });
      }
      if (errCode === 'SMS_AUTH_FAILED') {
        return res.status(503).json({
          success: false,
          deliveryChannel: 'sms',
          maskedTarget: resolved.maskedTarget,
          requiresProviderSetup: true,
          message:
            'SMS provider rejected the configured API credentials. Verify your Twilio or Fast2SMS keys in Settings → Secrets, or contact Admin (+91 9740261698).',
        });
      }
      return res.status(502).json({
        success: false,
        message: `Could not deliver verification code to ${resolved.maskedTarget}. Please verify your messaging credentials or contact Admin (+91 9740261698).`,
      });
    }

    return res.json({
      success: true,
      deliveryChannel: resolved.deliveryChannel,
      maskedTarget: resolved.maskedTarget,
      message:
        resolved.deliveryChannel === 'email'
          ? `A 6-digit verification code was sent to your Gmail (${resolved.maskedTarget}). Valid for 5 minutes.`
          : `No Gmail on file — a 6-digit verification code was sent via SMS to ${resolved.maskedTarget}. Valid for 5 minutes.`,
    });
  } catch (err: any) {
    console.error('[NAJAH Auth Error]', err);
    return res.status(500).json({ success: false, message: 'Server error processing OTP request.' });
  }
});

// Admin test dispatch endpoint to verify email or SMS OTP delivery handlers using configured credentials
app.post('/api/admin/test-dispatch', async (req, res) => {
  const caller = extractBearerCaller(req);
  if (!caller) {
    return res.status(401).json({ success: false, message: 'Authentication required.' });
  }
  if (caller.role !== 'admin') {
    return res.status(403).json({ success: false, message: 'Administrator access required.' });
  }

  const { channel, recipient } = req.body || {};
  if (!channel || !recipient) {
    return res.status(400).json({ success: false, message: 'Channel (email or sms) and recipient address are required.' });
  }

  const testOtp = '123456';
  try {
    if (channel === 'email') {
      await sendOtpViaEmail(String(recipient).trim(), testOtp, 'Admin Test Recipient');
      return res.json({
        success: true,
        message: `Successfully sent test email OTP to ${recipient} using configured email provider.`,
      });
    } else if (channel === 'sms') {
      await sendOtpViaSms(String(recipient).trim(), testOtp);
      return res.json({
        success: true,
        message: `Successfully sent test SMS OTP to ${recipient} using configured Twilio / SMS provider.`,
      });
    } else {
      return res.status(400).json({ success: false, message: 'Invalid test channel. Must be "email" or "sms".' });
    }
  } catch (err: any) {
    const code = err?.code;
    const msg = err?.message || String(err);
    if (code === 'EMAIL_NOT_CONFIGURED') {
      return res.status(503).json({ success: false, message: 'Email provider is not configured on the server. Add GMAIL_USER + GMAIL_APP_PASSWORD (or RESEND_API_KEY) in AI Studio Secrets.' });
    }
    if (code === 'EMAIL_AUTH_FAILED') {
      return res.status(503).json({ success: false, message: `Gmail authentication rejected (535-5.7.8): ${getGmailCredentialHint()}` });
    }
    if (code === 'SMS_NOT_CONFIGURED') {
      return res.status(503).json({ success: false, message: 'SMS provider is not configured on the server. Add TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, and TWILIO_PHONE_NUMBER in AI Studio Secrets.' });
    }
    if (code === 'SMS_AUTH_FAILED') {
      return res.status(503).json({ success: false, message: 'SMS provider rejected configured Twilio credentials. Verify TWILIO_ACCOUNT_SID and TWILIO_AUTH_TOKEN in Settings → Secrets.' });
    }
    return res.status(502).json({ success: false, message: `Test dispatch failed: ${msg}` });
  }
});
app.get('/api/admin/email-health', (req, res) => {
  const caller = extractBearerCaller(req);
  if (!caller) {
    return res.status(401).json({ success: false, message: 'Authentication required.' });
  }
  if (caller.role !== 'admin') {
    return res.status(403).json({ success: false, message: 'Administrator access required.' });
  }

  const resendApiKey = cleanSecretValue(process.env.RESEND_API_KEY);
  const resendFromEnv = cleanSecretValue(process.env.RESEND_FROM);
  const smtpFromEnv = cleanSecretValue(process.env.SMTP_FROM);
  const resolvedResendFrom = resolveResendFromAddress(resendFromEnv, smtpFromEnv);

  const rawGmailUser = resolveGmailUserFromEnv();
  const gmailPass = cleanSecretValue(process.env.GMAIL_APP_PASSWORD).replace(/[\s-]+/g, '');
  const gmailConfigured = Boolean(rawGmailUser && gmailPass);
  const gmailAppPasswordFormatValid = gmailConfigured ? /^[a-z]{16}$/i.test(gmailPass) : false;

  const smtpConfigured = Boolean(
    cleanSecretValue(process.env.SMTP_HOST) &&
      cleanSecretValue(process.env.SMTP_USER) &&
      cleanSecretValue(process.env.SMTP_PASS)
  );
  const smsCfg = readSmsProviderConfig();
  const twilioConfigured = Boolean(smsCfg.twilioSid && smsCfg.twilioToken && smsCfg.twilioFrom);
  const fast2SmsConfigured = Boolean(smsCfg.fast2SmsKey);
  const preferredOrder = resolveEmailProviderOrder(cleanSecretValue(process.env.EMAIL_PROVIDER));

  return res.json({
    success: true,
    emailReady: Boolean(resendApiKey || gmailConfigured || smtpConfigured),
    smsReady: Boolean(twilioConfigured || fast2SmsConfigured),
    preferredOrder,
    resend: {
      configured: Boolean(resendApiKey),
      hasCustomResendFrom: Boolean(resendFromEnv),
      usingSandboxSender: resolvedResendFrom.includes('onboarding@resend.dev'),
    },
    gmail: {
      configured: gmailConfigured,
      hasGmailUser: Boolean(rawGmailUser),
      appPasswordFormatValid: gmailAppPasswordFormatValid,
    },
    smtp: {
      configured: smtpConfigured,
    },
    sms: {
      twilioConfigured,
      fast2SmsConfigured,
    },
  });
});

// 2. Verify OTP & Reset Password Endpoint
app.post('/api/auth/otp/verify', async (req, res) => {
  try {
    await ensureSeedAccountsLoaded();
    const rawIdentifier =
      typeof req.body?.identifier === 'string'
        ? req.body.identifier
        : typeof req.body?.phone === 'string'
        ? req.body.phone
        : '';
    const { otp, newPassword } = req.body || {};

    if (!rawIdentifier.trim() || !otp || !newPassword) {
      return res.status(400).json({
        success: false,
        message: 'Email or phone number, 6-digit verification code, and new password are required.',
      });
    }

    const resolved = resolveRecoveryTarget(rawIdentifier);
    if (!resolved) {
      return res.status(404).json({
        success: false,
        message: 'Account not found in the directory.',
      });
    }

    const record = otpStore.get(resolved.lookupKey);
    if (!record) {
      return res.status(400).json({
        success: false,
        message: 'No active verification session found. Please request a new 6-digit code.',
      });
    }

    if (Date.now() > record.expiresAt) {
      otpStore.delete(resolved.lookupKey);
      return res.status(400).json({
        success: false,
        message: 'The verification code has expired. Please request a new code.',
      });
    }

    record.attempts += 1;
    if (record.attempts > 5) {
      otpStore.delete(resolved.lookupKey);
      return res.status(403).json({
        success: false,
        message: 'Too many incorrect attempts. For security, this code has been invalidated.',
      });
    }

    if (record.code !== String(otp).trim()) {
      return res.status(400).json({
        success: false,
        message: `Incorrect 6-digit code. ${5 - record.attempts} attempts remaining.`,
      });
    }

    if (String(newPassword).trim().length < 4) {
      return res.status(400).json({
        success: false,
        message: 'New password must be at least 4 characters long.',
      });
    }

    otpStore.delete(resolved.lookupKey);
    const updatedAccountIds = updateCredentialsByAccountIds(
      record.accountIds,
      String(newPassword).trim()
    );

    return res.json({
      success: true,
      updatedAccountIds,
      message: 'Password reset verified and synced across all devices. You can now sign in with your new password.',
    });
  } catch (err: any) {
    console.error('[NAJAH Auth Error]', err);
    return res.status(500).json({ success: false, message: 'Server error verifying OTP.' });
  }
});

// Setup HTTP + WebSocket Server + Vite development server middlewares
async function startServer() {
  await ensureSeedAccountsLoaded();
  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true });

  const wsIdentityMap = new WeakMap<WebSocket, SocketIdentity>();
  const presenceStore = new Map<string, ServerUserPresence>();

  const serializePresence = () => {
    const out: Record<string, { userId: string; role: string; status: 'online' | 'away'; lastActiveAt: string }> = {};
    presenceStore.forEach((val, key) => {
      out[key] = {
        userId: val.userId,
        role: val.role,
        status: val.status,
        lastActiveAt: val.lastActiveAt,
      };
    });
    return out;
  };

  const broadcast = (payload: unknown, excludeSocket?: WebSocket) => {
    const serialized = JSON.stringify(payload);
    wss.clients.forEach((client) => {
      if (client !== excludeSocket && client.readyState === WebSocket.OPEN) {
        client.send(serialized);
      }
    });
  };

  const broadcastPresence = () => {
    broadcast({ type: 'presence:sync', presence: serializePresence() });
  };

  const broadcastMessageScoped = (
    eventType: 'chat:message_created' | 'chat:message_updated',
    msg: ServerChatMessage,
    excludeSocket?: WebSocket
  ) => {
    const serialized = JSON.stringify({ type: eventType, message: msg });
    wss.clients.forEach((client) => {
      if (client !== excludeSocket && client.readyState === WebSocket.OPEN) {
        const identity = wsIdentityMap.get(client);
        if (isMessageVisibleToIdentity(msg, identity)) {
          client.send(serialized);
        }
      }
    });
  };

  const broadcastScopedInitAll = () => {
    wss.clients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        const identity = wsIdentityMap.get(client);
        if (identity) {
          client.send(
            JSON.stringify({
              type: 'chat:init',
              messages: filterMessagesForIdentity(chatMessagesStore, identity),
            })
          );
        }
      }
    });
  };

  const sendScopedInitToUser = (userId: string) => {
    wss.clients.forEach((client) => {
      if (client.readyState === WebSocket.OPEN) {
        const identity = wsIdentityMap.get(client);
        if (identity && identity.userId === userId) {
          client.send(
            JSON.stringify({
              type: 'chat:init',
              messages: filterMessagesForIdentity(chatMessagesStore, identity),
            })
          );
        }
      }
    });
  };

  // Cross-Device Bootstrap Endpoint (Returns sanitized modules only; NEVER passwords or private admin email to non-admins)
  app.get('/api/portal/bootstrap', (req, res) => {
    const caller = extractBearerCaller(req);
    const viewerRole = caller?.role || null;
    const sanitizedModules: Record<string, StoredModuleEntry> = {};
    for (const [k, entry] of Object.entries(portalModulesStore)) {
      sanitizedModules[k] = {
        version: entry.version,
        updatedAt: entry.updatedAt,
        value: sanitizeModuleForViewer(k, entry.value, viewerRole),
      };
    }
    return res.json({
      success: true,
      version: portalStateVersion,
      modules: sanitizedModules,
    });
  });

  // Server-Side Login Endpoint (Verifies against synced scrypt credential store & issues Bearer token)
  app.post('/api/auth/login', async (req, res) => {
    await ensureSeedAccountsLoaded();
    const rawBody = (req.body || {}) as Record<string, unknown>;
    const rawRole = rawBody.role;
    const phoneOrUsername = rawBody.phoneOrUsername;
    const password = rawBody.password;
    if (
      (rawRole !== 'admin' && rawRole !== 'teacher' && rawRole !== 'committee' && rawRole !== 'student') ||
      typeof phoneOrUsername !== 'string' ||
      typeof password !== 'string'
    ) {
      return res.status(400).json({ success: false, message: 'Role, username/phone, and password are required.' });
    }
    const role: PortalRole = rawRole;

    const cleanInput = phoneOrUsername.trim();
    const cleanPass = password.trim();
    const account = findAccountInStore(role, cleanInput);
    if (!account) {
      const msgMap: Record<PortalRole, string> = {
        admin: 'Invalid Admin credentials. Check your phone number / ID and password.',
        teacher: 'Class Teacher account not found. Please check your username or phone number.',
        committee: 'Core Committee account not found. Credentials must be assigned by the Main Administrator.',
        student: 'Student account not found. This is a private portal accessible only to admin-enrolled students.',
      };
      return res.status(401).json({ success: false, message: msgMap[role] });
    }

    if (account.isSuspended || account.status === 'suspended') {
      return res.status(403).json({
        success: false,
        message: 'This account has been suspended by the Main Administrator.',
      });
    }

    const cred = credentialsStore[String(account.id)];
    if (!cred || !verifyPasswordScrypt(cleanPass, cred.passwordHash)) {
      return res.status(401).json({
        success: false,
        message:
          role === 'student'
            ? 'Incorrect password. You can use Forgot Password to reset via SMS OTP.'
            : `Incorrect password for ${role} account.`,
      });
    }

    const safeUser = stripPasswordsDeep(account) as Record<string, any>;
    const token = signSessionToken({
      userId: String(account.id),
      role,
      name: String(account.name || 'User'),
      username: String(account.username || account.phone || account.id),
      designation: account.designation ? String(account.designation) : undefined,
      exp: Date.now() + TOKEN_TTL_MS,
    });

    if (role === 'student') {
      const nowIso = new Date().toISOString();
      const updatedUser = { ...safeUser, lastLoginAt: nowIso, lastActiveAt: Date.now() };
      const list = ((portalModulesStore.students?.value as Array<Record<string, any>>) || []).map((s) =>
        s.id === account.id ? updatedUser : s
      );
      const nextVer = (portalModulesStore.students?.version || 0) + 1;
      portalStateVersion += 1;
      portalModulesStore.students = {
        version: nextVer,
        updatedAt: nowIso,
        value: list,
      };
      schedulePersistSnapshot();
      broadcast({
        type: 'portal:module_updated',
        moduleKey: 'students',
        version: nextVer,
        updatedAt: nowIso,
        value: list,
      });
      return res.json({ success: true, user: updatedUser, token, version: portalStateVersion });
    }

    return res.json({ success: true, user: safeUser, token, version: portalStateVersion });
  });

  // Unlock session after browser reload when Bearer token was cleared from JS memory
  app.post('/api/auth/session-unlock', async (req, res) => {
    await ensureSeedAccountsLoaded();
    const { role, accountId, password } = req.body || {};
    if (
      (role !== 'admin' && role !== 'teacher' && role !== 'committee' && role !== 'student') ||
      typeof accountId !== 'string' ||
      typeof password !== 'string'
    ) {
      return res.status(400).json({ success: false, message: 'Invalid unlock request.' });
    }
    const cred = credentialsStore[accountId];
    if (!cred || cred.role !== role || !verifyPasswordScrypt(password.trim(), cred.passwordHash)) {
      return res.status(401).json({ success: false, message: 'Incorrect password.' });
    }
    let matchedAccount: Record<string, any> | null = null;
    if (role === 'committee') {
      const list = (portalModulesStore.committee_members?.value as Array<Record<string, any>>) || [];
      matchedAccount = list.find((c) => c.id === accountId) || null;
    }
    const token = signSessionToken({
      userId: accountId,
      role,
      name: String(matchedAccount?.name || cred.username || accountId),
      username: cred.username || cred.phone || accountId,
      designation: matchedAccount?.designation ? String(matchedAccount.designation) : undefined,
      exp: Date.now() + TOKEN_TTL_MS,
    });
    return res.json({ success: true, token });
  });

  // Protected Server Password Change & Reset Endpoint
  app.post('/api/auth/change-password', (req, res) => {
    const caller = extractBearerCaller(req);
    if (!caller) {
      return res.status(401).json({ success: false, message: 'Session authentication required.' });
    }

    const { targetRole, targetAccountId, currentPassword, newPassword } = req.body || {};
    if (
      (targetRole !== 'admin' && targetRole !== 'teacher' && targetRole !== 'committee' && targetRole !== 'student') ||
      typeof targetAccountId !== 'string' ||
      !targetAccountId.trim() ||
      typeof newPassword !== 'string' ||
      newPassword.trim().length < 4
    ) {
      return res.status(400).json({ success: false, message: 'Valid target account and new password are required.' });
    }

    const isSelf = caller.userId === targetAccountId;
    const isMainAdmin = caller.role === 'admin';

    if (!isSelf && !isMainAdmin) {
      return res.status(403).json({ success: false, message: 'Only Main Administrator can reset other accounts.' });
    }

    const existingCred = credentialsStore[targetAccountId];
    if (isSelf) {
      if (typeof currentPassword !== 'string' || !existingCred || !verifyPasswordScrypt(currentPassword, existingCred.passwordHash)) {
        return res.status(401).json({ success: false, message: 'Current password is incorrect.' });
      }
    }

    const nowIso = new Date().toISOString();
    const nextPasswordVersion = (existingCred?.passwordVersion || 1) + 1;
    credentialsStore[targetAccountId] = {
      accountId: targetAccountId,
      role: targetRole,
      username: existingCred?.username,
      phone: existingCred?.phone,
      rollNo: existingCred?.rollNo,
      passwordHash: hashPasswordScrypt(newPassword.trim()),
      passwordVersion: nextPasswordVersion,
      updatedAt: nowIso,
    };

    portalStateVersion += 1;
    schedulePersistSnapshot();
    broadcast({
      type: 'portal:credential_updated',
      accountId: targetAccountId,
      role: targetRole,
      passwordVersion: nextPasswordVersion,
      updatedAt: nowIso,
    });

    return res.json({
      success: true,
      accountId: targetAccountId,
      passwordVersion: nextPasswordVersion,
      message: 'Password updated and synced across all devices.',
    });
  });

  // Protected Cross-Device State Sync Endpoint
  app.post('/api/portal/sync', (req, res) => {
    const caller = extractBearerCaller(req);
    if (!caller) {
      return res.status(401).json({ success: false, message: 'Authentication token required to sync changes.' });
    }

    const { moduleKey, value, credentialsToSet } = req.body || {};
    if (typeof moduleKey !== 'string' || !ALLOWED_SYNC_MODULES.has(moduleKey)) {
      return res.status(400).json({ success: false, message: 'Invalid portal module key.' });
    }

    if (ADMIN_ONLY_SYNC_MODULES.has(moduleKey) && caller.role !== 'admin') {
      return res.status(403).json({ success: false, message: `Only Main Administrator can modify "${moduleKey}".` });
    }

    if (moduleKey === 'locked_modules' && caller.role !== 'admin') {
      return res.status(403).json({ success: false, message: 'Only Main Administrator can manage module locks.' });
    }

    if (caller.role === 'student' && !STUDENT_WRITABLE_MODULES.has(moduleKey)) {
      return res.status(403).json({ success: false, message: `Students cannot overwrite module "${moduleKey}".` });
    }

    const nowIso = new Date().toISOString();

    // Handle credential updates (Main Administrator only; self password changes go through /api/auth/change-password)
    if (Array.isArray(credentialsToSet)) {
      if (caller.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Only Main Administrator can set credentials.' });
      }
      for (const c of credentialsToSet) {
        if (!c || !c.accountId || !c.password || !c.role) continue;
        const prevCred = credentialsStore[String(c.accountId)];
        credentialsStore[String(c.accountId)] = {
          accountId: String(c.accountId),
          role: c.role,
          username: c.username ? String(c.username) : prevCred?.username,
          phone: c.phone ? String(c.phone) : prevCred?.phone,
          rollNo: c.rollNo ? String(c.rollNo) : prevCred?.rollNo,
          passwordHash: hashPasswordScrypt(String(c.password).trim()),
          passwordVersion: (prevCred?.passwordVersion || 0) + 1,
          updatedAt: nowIso,
        };
      }
    }

    let nextValue = stripPasswordsDeep(value);

    // If a student syncs 'students', only allow updating their own non-privileged profile fields
    if (caller.role === 'student' && moduleKey === 'students' && Array.isArray(nextValue)) {
      const existingList = (portalModulesStore.students?.value as Array<Record<string, any>>) || [];
      const existingSelf = existingList.find((s) => s.id === caller.userId);
      const incomingSelf = (nextValue as Array<Record<string, any>>).find((s) => s.id === caller.userId);
      if (incomingSelf && existingSelf && existingList.length > 0) {
        const sanitizedSelf = {
          ...incomingSelf,
          committeeDesignation: existingSelf.committeeDesignation,
          status: existingSelf.status,
          isSuspended: existingSelf.isSuspended,
          role: existingSelf.role,
        };
        nextValue = existingList.map((s) => (s.id === caller.userId ? sanitizedSelf : s));
      } else {
        return res.status(403).json({ success: false, message: 'Students can only update their own profile.' });
      }
    }

    const nextModVersion = (portalModulesStore[moduleKey]?.version || 0) + 1;
    portalStateVersion += 1;
    portalModulesStore[moduleKey] = {
      version: nextModVersion,
      updatedAt: nowIso,
      value: nextValue,
    };

    if (moduleKey === 'emergency_broadcast' && nextValue && typeof nextValue === 'object') {
      emergencyBroadcastStore = nextValue as ServerEmergencyBroadcast;
      broadcast({ type: 'emergency:updated', broadcast: emergencyBroadcastStore });
    }

    schedulePersistSnapshot();

    if (moduleKey === 'admin') {
      wss.clients.forEach((client) => {
        if (client.readyState === WebSocket.OPEN) {
          const identity = wsIdentityMap.get(client);
          client.send(
            JSON.stringify({
              type: 'portal:module_updated',
              moduleKey,
              version: nextModVersion,
              updatedAt: nowIso,
              value: sanitizeModuleForViewer('admin', nextValue, identity?.role || null),
            })
          );
        }
      });
    } else {
      broadcast({
        type: 'portal:module_updated',
        moduleKey,
        version: nextModVersion,
        updatedAt: nowIso,
        value: nextValue,
      });
    }

    return res.json({
      success: true,
      moduleKey,
      version: nextModVersion,
      stateVersion: portalStateVersion,
    });
  });

  // Chat REST endpoints for initial sync / fallback (strictly scoped to caller identity)
  app.get('/api/chat/messages', (req, res) => {
    const userId = typeof req.query.userId === 'string' ? req.query.userId.trim() : '';
    const role = typeof req.query.role === 'string' ? req.query.role.trim() : '';
    if (!userId || (role !== 'admin' && role !== 'teacher' && role !== 'committee' && role !== 'student')) {
      return res.json({ success: true, messages: [] });
    }
    return res.json({
      success: true,
      messages: filterMessagesForIdentity(chatMessagesStore, { userId, role }),
    });
  });

  app.post('/api/chat/messages', (req, res) => {
    const incoming = req.body?.message as ServerChatMessage | undefined;
    if (!incoming || !incoming.id || !incoming.senderId || !incoming.receiverId) {
      return res.status(400).json({ success: false, message: 'Invalid chat message payload.' });
    }
    if (!canRoleSendToChannel(incoming.receiverId, incoming.senderRole)) {
      return res.status(403).json({ success: false, message: 'Your role cannot post in this group channel.' });
    }
    const normalizedIncoming: ServerChatMessage = {
      ...incoming,
      deletedBy: Array.isArray(incoming.deletedBy)
        ? incoming.deletedBy
        : Array.isArray(incoming.deletedForUsers)
        ? incoming.deletedForUsers
        : [],
    };
    if (!chatMessagesStore.some((m) => m.id === normalizedIncoming.id)) {
      chatMessagesStore = [...chatMessagesStore, normalizedIncoming];
      schedulePersistSnapshot();
    }
    return res.json({ success: true, message: normalizedIncoming });
  });

  app.post('/api/chat/messages/read', (req, res) => {
    const { messageIds, userId, userName, role } = req.body || {};
    if (
      !Array.isArray(messageIds) ||
      typeof userId !== 'string' ||
      !userId.trim() ||
      (role !== 'admin' && role !== 'teacher' && role !== 'committee' && role !== 'student')
    ) {
      return res.status(400).json({ success: false, message: 'Valid messageIds, userId, and role are required.' });
    }

    const identity: SocketIdentity = { userId: userId.trim(), role };
    const readAt = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const receipt: ServerChatReadReceipt = {
      userId: identity.userId,
      userName: typeof userName === 'string' && userName.trim() ? userName.trim() : identity.userId,
      role,
      readAt,
    };
    const targetSet = new Set(messageIds.map((id: unknown) => String(id)));
    const updatedIds: string[] = [];

    chatMessagesStore = chatMessagesStore.map((m) => {
      if (!targetSet.has(m.id)) return m;
      if (!isMessageVisibleToIdentity(m, identity) || m.senderId === identity.userId) return m;
      const currentReads = m.readBy || [];
      if (currentReads.some((r) => r.userId === identity.userId)) return m;
      updatedIds.push(m.id);
      return { ...m, readBy: [...currentReads, receipt] };
    });
    if (updatedIds.length > 0) schedulePersistSnapshot();

    return res.json({ success: true, updatedIds, receipt });
  });

  app.post('/api/chat/messages/pin', (req, res) => {
    const { messageId, isPinned, pinnedBy, pinnedAt, userId, role } = req.body || {};
    if (!messageId) {
      return res.status(400).json({ success: false, message: 'messageId is required.' });
    }
    const callerIdentity: SocketIdentity | undefined =
      typeof userId === 'string' &&
      userId.trim() &&
      (role === 'admin' || role === 'teacher' || role === 'committee' || role === 'student')
        ? { userId: userId.trim(), role }
        : undefined;

    if (!callerIdentity) {
      return res.status(401).json({ success: false, message: 'Authenticated user identity is required to pin messages.' });
    }

    let updated: ServerChatMessage | null = null;
    let forbidden = false;
    chatMessagesStore = chatMessagesStore.map((m) => {
      if (m.id !== messageId) return m;
      if (!canIdentityPinMessage(m, callerIdentity)) {
        forbidden = true;
        return m;
      }
      updated = {
        ...m,
        isPinned: Boolean(isPinned),
        pinnedBy: isPinned ? pinnedBy : undefined,
        pinnedAt: isPinned ? pinnedAt : undefined,
      };
      return updated;
    });
    if (forbidden && !updated) {
      return res.status(403).json({ success: false, message: 'You do not have permission to pin this message.' });
    }
    if (updated) schedulePersistSnapshot();
    return res.json({ success: Boolean(updated), message: updated });
  });

  app.post('/api/attendance/sync', (req, res) => {
    const { students, attendance } = req.body || {};
    if (Array.isArray(students)) {
      studentsSnapshotStore = students.map((s: any) => ({
        id: String(s.id || ''),
        name: String(s.name || 'Student'),
        rollNo: String(s.rollNo || 'N/A'),
        avatar: String(s.avatar || ''),
        department: s.department ? String(s.department) : undefined,
      }));
    }
    if (Array.isArray(attendance)) {
      attendanceSnapshotStore = attendance.map((a: any) => ({
        id: String(a.id || ''),
        date: String(a.date || ''),
        studentId: String(a.studentId || ''),
        status: a.status || 'present',
      }));
    }
    const { topEntries, allRanked } = computeServerTopStreaks(5);
    return res.json({ success: true, topEntries, totalStudents: allRanked.length });
  });

  app.get('/api/attendance/streaks', (req, res) => {
    const limitParam = parseInt(String(req.query.limit || '5'), 10);
    const limit = Number.isFinite(limitParam) && limitParam > 0 ? Math.min(limitParam, 50) : 5;
    const { topEntries, allRanked } = computeServerTopStreaks(limit);
    return res.json({
      success: true,
      topEntries,
      allRanked,
      updatedAt: new Date().toISOString(),
    });
  });

  app.get('/api/emergency-broadcast', (_req, res) => {
    return res.json({ success: true, broadcast: emergencyBroadcastStore });
  });

  app.post('/api/emergency-broadcast', async (req, res) => {
    const caller = extractBearerCaller(req);
    if (!caller || caller.role !== 'admin') {
      return res.status(403).json({
        success: false,
        message: 'Only Main Administrator can update emergency broadcasts.',
      });
    }
    const body = req.body || {};
    const active = Boolean(body.active);
    const title = typeof body.title === 'string' && body.title.trim() ? body.title.trim() : emergencyBroadcastStore.title;
    const message =
      typeof body.message === 'string' && body.message.trim()
        ? body.message.trim()
        : emergencyBroadcastStore.message;
    const activatedBy =
      typeof body.activatedBy === 'string' && body.activatedBy.trim()
        ? body.activatedBy.trim()
        : emergencyBroadcastStore.activatedBy || 'Main Administrator';
    const nowIso = new Date().toISOString();

    emergencyBroadcastStore = {
      active,
      id: typeof body.id === 'string' && body.id.trim() ? body.id.trim() : emergencyBroadcastStore.id,
      title,
      message,
      activatedAt: active
        ? emergencyBroadcastStore.active && emergencyBroadcastStore.activatedAt
          ? emergencyBroadcastStore.activatedAt
          : nowIso
        : '',
      activatedBy,
      updatedAt: nowIso,
    };

    schedulePersistSnapshot();
    broadcast({ type: 'emergency:updated', broadcast: emergencyBroadcastStore });

    let smsDelivery: EmergencySmsDispatchResult | undefined;
    if (active && body.sendSmsAlert === true) {
      smsDelivery = await dispatchEmergencySmsBroadcast(title, message);
    }

    return res.json({ success: true, broadcast: emergencyBroadcastStore, smsDelivery });
  });

  app.post('/api/emergency-broadcast/sms', async (req, res) => {
    const caller = extractBearerCaller(req);
    if (!caller || caller.role !== 'admin') {
      return res.status(403).json({
        success: false,
        message: 'Only Main Administrator can dispatch emergency SMS alerts.',
      });
    }
    const body = req.body || {};
    const title =
      typeof body.title === 'string' && body.title.trim()
        ? body.title.trim()
        : emergencyBroadcastStore.title;
    const message =
      typeof body.message === 'string' && body.message.trim()
        ? body.message.trim()
        : emergencyBroadcastStore.message;

    const result = await dispatchEmergencySmsBroadcast(title, message);
    const statusCode = result.success ? 200 : result.requiresProviderSetup ? 503 : 400;
    return res.status(statusCode).json(result);
  });

  // =========================================================================
  // STUDYING SYSTEM FILE UPLOAD & DOWNLOAD (Path-Confined Local Storage)
  // =========================================================================
  const STUDY_MIME_BY_EXT: Record<string, { mime: string; inline: boolean }> = {
    '.pdf': { mime: 'application/pdf', inline: true },
    '.doc': { mime: 'application/msword', inline: false },
    '.docx': {
      mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      inline: false,
    },
    '.ppt': { mime: 'application/vnd.ms-powerpoint', inline: false },
    '.pptx': {
      mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
      inline: false,
    },
    '.xls': { mime: 'application/vnd.ms-excel', inline: false },
    '.xlsx': {
      mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
      inline: false,
    },
    '.txt': { mime: 'text/plain; charset=utf-8', inline: true },
    '.md': { mime: 'text/plain; charset=utf-8', inline: true },
    '.csv': { mime: 'text/csv; charset=utf-8', inline: true },
    '.png': { mime: 'image/png', inline: true },
    '.jpg': { mime: 'image/jpeg', inline: true },
    '.jpeg': { mime: 'image/jpeg', inline: true },
    '.webp': { mime: 'image/webp', inline: true },
  };

  app.post('/api/study-materials/upload', async (req, res) => {
    const caller = extractBearerCaller(req);
    if (!caller) {
      return res.status(401).json({
        success: false,
        message: 'Authentication required to upload study materials.',
      });
    }

    const { fileName, base64Data } = req.body || {};
    if (typeof fileName !== 'string' || !fileName.trim() || typeof base64Data !== 'string' || !base64Data.trim()) {
      return res.status(400).json({
        success: false,
        message: 'File name and valid file contents are required.',
      });
    }

    const baseName = path.basename(fileName.trim());
    const ext = path.extname(baseName).toLowerCase();
    const extConfig = STUDY_MIME_BY_EXT[ext];
    if (!extConfig) {
      return res.status(400).json({
        success: false,
        message: 'Unsupported file format. Upload PDF, DOC/DOCX, PPT/PPTX, XLS/XLSX, TXT, MD, CSV, or PNG/JPG/WEBP.',
      });
    }

    const cleanBase64 = base64Data.includes(',') ? base64Data.split(',')[1] : base64Data;
    const buffer = Buffer.from(cleanBase64, 'base64');
    if (buffer.length === 0 || buffer.length > 10 * 1024 * 1024) {
      return res.status(400).json({
        success: false,
        message: 'File must be between 1 byte and 10 MB.',
      });
    }

    const storedName = `${Date.now()}-${crypto.randomUUID()}${ext}`;
    const resolvedTarget = path.resolve(STUDY_FILES_DIR, storedName);
    if (!resolvedTarget.startsWith(STUDY_FILES_DIR + path.sep)) {
      return res.status(400).json({ success: false, message: 'Invalid storage path.' });
    }

    try {
      await fs.promises.mkdir(STUDY_FILES_DIR, { recursive: true });
      await fs.promises.writeFile(resolvedTarget, buffer);
      return res.json({
        success: true,
        storedName,
        fileName: baseName,
        fileUrl: `/api/study-materials/files/${storedName}`,
        fileSize: buffer.length,
        mimeType: extConfig.mime,
      });
    } catch (err) {
      console.error('[NAJAH Portal] Study material upload failed:', err);
      return res.status(500).json({
        success: false,
        message: 'Failed to save study file on server.',
      });
    }
  });

  app.get('/api/study-materials/files/:storedName', (req, res) => {
    const rawName = String(req.params.storedName || '').trim();
    if (!rawName || !/^[a-zA-Z0-9._-]+$/.test(rawName) || rawName.includes('..')) {
      return res.status(400).json({ success: false, message: 'Invalid file reference.' });
    }

    const ext = path.extname(rawName).toLowerCase();
    const extConfig = STUDY_MIME_BY_EXT[ext];
    if (!extConfig) {
      return res.status(403).json({ success: false, message: 'Unsupported file extension.' });
    }

    const resolvedTarget = path.resolve(STUDY_FILES_DIR, rawName);
    if (!resolvedTarget.startsWith(STUDY_FILES_DIR + path.sep) || !fs.existsSync(resolvedTarget)) {
      return res.status(404).json({ success: false, message: 'Study file not found.' });
    }

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Type', extConfig.mime);
    res.setHeader(
      'Content-Disposition',
      `${extConfig.inline ? 'inline' : 'attachment'}; filename="${rawName}"`
    );
    return res.sendFile(resolvedTarget);
  });

  // =========================================================================
  // NAJAH AI ROBOT ASSISTANT (Server-Side Gemini 4 + Strict Role-Scoped Data)
  // =========================================================================
  const buildScopedPortalContextForCaller = (
    caller: BearerSessionPayload,
    rawClientSnapshot?: Record<string, unknown>
  ) => {
    const clientSnap =
      rawClientSnapshot && typeof rawClientSnapshot === 'object'
        ? (stripPasswordsDeep(rawClientSnapshot) as Record<string, unknown>)
        : {};

    const getModArray = <T = Record<string, unknown>>(key: string, clientKey?: string): T[] => {
      const serverVal = portalModulesStore[key]?.value;
      if (Array.isArray(serverVal) && serverVal.length > 0) {
        return stripPasswordsDeep(serverVal) as T[];
      }
      const fallbackKey = clientKey || key;
      const clientVal = clientSnap[fallbackKey] ?? clientSnap[key];
      if (Array.isArray(clientVal) && clientVal.length > 0) {
        return clientVal as T[];
      }
      return Array.isArray(serverVal) ? (stripPasswordsDeep(serverVal) as T[]) : [];
    };

    const getModObject = <T extends Record<string, unknown>>(key: string): T | null => {
      const serverVal = portalModulesStore[key]?.value;
      if (serverVal && typeof serverVal === 'object' && !Array.isArray(serverVal)) {
        return stripPasswordsDeep(serverVal) as T;
      }
      const clientVal = clientSnap[key];
      if (clientVal && typeof clientVal === 'object' && !Array.isArray(clientVal)) {
        return clientVal as T;
      }
      return null;
    };

    const adminObj = getModObject<{ name?: string; username?: string; email?: string }>('admin');
    const teachers = getModArray<{
      id: string;
      name: string;
      designation?: string;
      department?: string;
      status?: string;
    }>('teachers');
    const committeeMembers = getModArray<{
      id: string;
      name: string;
      designation?: string;
      status?: string;
    }>('committee_members');
    const students = getModArray<{
      id: string;
      name: string;
      rollNo: string;
      department?: string;
      dateOfBirth?: string;
      rewardPoints?: number;
      badgesCount?: number;
      attendanceCount?: number;
      committeeDesignation?: string;
      status?: string;
    }>('students');
    const events = getModArray<{
      id: string;
      title: string;
      date?: string;
      time?: string;
      category?: string;
      venue?: string;
      description?: string;
      status?: string;
      registeredStudentIds?: string[];
    }>('events');
    const notices = getModArray<{
      id: string;
      title: string;
      category?: string;
      publishedDate?: string;
      content?: string;
    }>('notices');
    const assignments = getModArray<{
      id: string;
      title: string;
      subject?: string;
      dueDate?: string;
      maxMarks?: number;
      description?: string;
      registeredStudentIds?: string[];
      submissions?: Array<{ studentId: string; status?: string; score?: number; grade?: string }>;
    }>('assignments');
    const studyMaterials = getModArray<{
      id: string;
      title: string;
      subject?: string;
      description?: string;
      materialType?: string;
      uploadedByName?: string;
      uploadedAt?: string;
    }>('study_materials');
    const rewards = getModArray<{
      id: string;
      studentId: string;
      studentName?: string;
      points: number;
      reason?: string;
      category?: string;
      awardedDate?: string;
    }>('rewards');
    const digitalBadges = getModArray<{
      id: string;
      studentId: string;
      badgeTitle: string;
      tier?: string;
      category?: string;
    }>('digital_badges');
    const certificates = getModArray<{
      id: string;
      studentId: string;
      title: string;
      category?: string;
      issuedDate?: string;
    }>('certificates');
    const fees = getModArray<{
      id: string;
      title: string;
      amount: number;
      target?: string;
      studentIds?: string[];
      dueDate?: string;
      category?: string;
    }>('fees');
    const feePayments = getModArray<{
      id: string;
      studentId: string;
      feeId?: string;
      feeTitle?: string;
      amountPaid: number;
      totalDue?: number;
      status: string;
      paymentDate?: string;
    }>('fee_payments');
    const expenses = getModArray<{ id: string; title?: string; amount: number; category?: string; date?: string }>(
      'class_expenses'
    );
    const fundDeposits = getModArray<{ id: string; amount: number; source?: string }>('fund_deposits');
    const adjustments = getModArray<{
      id: string;
      studentId: string;
      direction: string;
      operation: string;
      amount: number;
      reason?: string;
    }>('finance_adjustments');
    const teacherFinance = getModArray<{
      id: string;
      entryKind: string;
      operation: string;
      amount: number;
      description?: string;
    }>('teacher_finance');
    const monthlyReports = getModArray<{ id: string; monthLabel?: string; status?: string }>('monthly_reports');
    const schedule = getModArray<{
      id: string;
      day?: string;
      subject?: string;
      time?: string;
      teacher?: string;
      room?: string;
    }>('schedule');
    const deadlines = getModArray<{
      id: string;
      title?: string;
      dueDate?: string;
      date?: string;
      category?: string;
      priority?: string;
    }>('deadlines');
    const holidays = getModArray<{
      id: string;
      title?: string;
      date?: string;
      reason?: string;
    }>('holidays');
    const pointRequests = getModArray<{
      id: string;
      studentId: string;
      studentName?: string;
      reason?: string;
      pointsRequested?: number;
      status?: string;
      submittedAt?: string;
    }>('point_requests');
    const inquiries = getModArray<{
      id: string;
      studentId?: string;
      studentName?: string;
      subject?: string;
      message?: string;
      status?: string;
      reply?: string;
    }>('inquiries');

    const effectiveAttendance: ServerAttendanceRecord[] =
      attendanceSnapshotStore.length > 0
        ? attendanceSnapshotStore
        : Array.isArray(clientSnap.attendance)
        ? (clientSnap.attendance as Array<Record<string, unknown>>).map((a) => ({
            id: String(a?.id || ''),
            date: String(a?.date || ''),
            studentId: String(a?.studentId || ''),
            status: (a?.status as ServerAttendanceRecord['status']) || 'present',
          }))
        : [];

    const activeEmergency = emergencyBroadcastStore.active
      ? {
          active: true,
          title: emergencyBroadcastStore.title,
          message: emergencyBroadcastStore.message,
          activatedBy: emergencyBroadcastStore.activatedBy,
        }
      : { active: false };

    const batchDirectory = {
      batchName: 'NAJAH 9th Batch',
      totalStudentsCount: students.length,
      activeStudentsCount: students.filter((s) => s.status !== 'suspended').length,
      mainAdministrator: adminObj?.name || 'Najah Class Administrator',
      adminContactEmail: ADMIN_PUBLIC_CONTACT_EMAIL,
      adminContactPhone: '+91 9740261698',
      classTeachers: teachers
        .filter((t) => t.status !== 'suspended')
        .map((t) => ({
          name: t.name,
          designation: t.designation || 'Class Teacher',
          department: t.department || '9th Batch',
        })),
      coreCommitteeMembers: committeeMembers
        .filter((c) => c.status !== 'suspended')
        .map((c) => ({
          name: c.name,
          designation: c.designation || 'Committee Member',
        })),
    };

    const sharedSummary = {
      upcomingEventsCount: events.length,
      upcomingEvents: events.slice(0, 12).map((e) => ({
        title: e.title,
        date: e.date,
        time: e.time,
        category: e.category,
        venue: e.venue,
        status: e.status,
        description: e.description ? String(e.description).slice(0, 140) : '',
        registeredCount: e.registeredStudentIds?.length || 0,
      })),
      latestNoticesCount: notices.length,
      latestNotices: notices.slice(0, 10).map((n) => ({
        title: n.title,
        category: n.category,
        publishedDate: n.publishedDate,
        content: n.content ? String(n.content).slice(0, 180) : '',
      })),
      soloProgramsCount: assignments.length,
      soloPrograms: assignments.slice(0, 10).map((a) => ({
        title: a.title,
        subject: a.subject,
        dueDate: a.dueDate,
        maxMarks: a.maxMarks,
      })),
      studyingSystemResources: {
        totalMaterials: studyMaterials.length,
        materials: studyMaterials.slice(0, 12).map((m) => ({
          title: m.title,
          subject: m.subject,
          type: m.materialType,
          uploadedBy: m.uploadedByName,
          uploadedAt: m.uploadedAt,
        })),
      },
      timetableSchedule: schedule.slice(0, 25).map((p) => ({
        day: p.day,
        time: p.time,
        subject: p.subject,
        teacher: p.teacher,
      })),
      upcomingDeadlines: deadlines.slice(0, 10).map((d) => ({
        title: d.title,
        date: d.dueDate || d.date,
        category: d.category,
        priority: d.priority,
      })),
      holidays: holidays.slice(0, 10).map((h) => ({
        title: h.title || h.reason,
        date: h.date,
      })),
      emergencyBroadcast: activeEmergency,
    };

    if (caller.role === 'student') {
      const me = students.find((s) => s.id === caller.userId);
      const myRewards = rewards.filter((r) => r.studentId === caller.userId);
      const myBadges = digitalBadges.filter((b) => b.studentId === caller.userId);
      const myCertificates = certificates.filter((c) => c.studentId === caller.userId);
      const myAssignedFees = fees.filter(
        (f) => f.target === 'all' || (Array.isArray(f.studentIds) && f.studentIds.includes(caller.userId))
      );
      const myTotalDue = myAssignedFees.reduce((s, f) => s + Number(f.amount || 0), 0);
      const myPayments = feePayments.filter((p) => p.studentId === caller.userId);
      const myTotalPaid = myPayments
        .filter((p) => p.status === 'Paid')
        .reduce((s, p) => s + Number(p.amountPaid || 0), 0);
      const myAdjToCommittee = adjustments
        .filter((a) => a.studentId === caller.userId && a.direction === 'student-to-committee')
        .reduce((s, a) => s + (a.operation === '+' ? Number(a.amount || 0) : -Number(a.amount || 0)), 0);
      const myPendingBalance = Math.max(0, myTotalDue - myTotalPaid + myAdjToCommittee);
      const myAttendance = effectiveAttendance.filter((r) => r.studentId === caller.userId);
      const presentDays = myAttendance.filter((r) => r.status === 'present').length;
      const absentDays = myAttendance.filter((r) => r.status === 'absent').length;
      const lateDays = myAttendance.filter((r) => r.status === 'late').length;
      const myRegisteredEvents = events
        .filter((e) => Array.isArray(e.registeredStudentIds) && e.registeredStudentIds.includes(caller.userId))
        .map((e) => e.title);
      const myPointRequests = pointRequests.filter((r) => r.studentId === caller.userId);
      const myInquiries = inquiries.filter((inq) => inq.studentId === caller.userId);

      return {
        caller: {
          role: 'student',
          name: me?.name || caller.name,
          rollNo: me?.rollNo || '',
          department: me?.department || '9th Batch',
          committeeDesignation: me?.committeeDesignation || 'Student',
        },
        privacyBoundary:
          'Student personal scope ONLY. Never fabricate or reveal any other student personal finances, points, attendance, or private records.',
        batchDirectory,
        personalRecord: {
          dateOfBirth: me?.dateOfBirth || '',
          rewardPoints: Number(me?.rewardPoints ?? myRewards.reduce((s, r) => s + Number(r.points || 0), 0)),
          recentRewardEntries: myRewards.slice(0, 6).map((r) => ({
            points: r.points,
            reason: r.reason,
            category: r.category,
            date: r.awardedDate,
          })),
          digitalBadges: myBadges.map((b) => ({ title: b.badgeTitle, tier: b.tier })),
          certificates: myCertificates.map((c) => ({ title: c.title, issuedDate: c.issuedDate })),
          attendanceSummary: {
            totalMarkedDays: myAttendance.length,
            presentDays: myAttendance.length > 0 ? presentDays : Number(me?.attendanceCount || 0),
            absentDays,
            lateDays,
            attendanceRatePercent:
              myAttendance.length > 0 ? Math.round((presentDays / myAttendance.length) * 100) : 0,
          },
          financeSummaryInINR: {
            assignedFeesCount: myAssignedFees.length,
            assignedFees: myAssignedFees.map((f) => ({
              title: f.title,
              amountInr: f.amount,
              dueDate: f.dueDate,
            })),
            totalDueInr: myTotalDue,
            totalPaidInr: myTotalPaid,
            pendingBalanceInr: myPendingBalance,
            recentTransactions: myPayments.slice(0, 6).map((p) => ({
              fee: p.feeTitle,
              amountPaid: p.amountPaid,
              status: p.status,
              date: p.paymentDate,
            })),
          },
          myRegisteredEvents,
          myPointRequests: myPointRequests.slice(0, 5).map((r) => ({
            reason: r.reason,
            points: r.pointsRequested,
            status: r.status,
          })),
          myInquiries: myInquiries.slice(0, 5).map((i) => ({
            subject: i.subject,
            status: i.status,
            reply: i.reply,
          })),
        },
        sharedBatchData: sharedSummary,
      };
    }

    const designLower = (caller.designation || '').toLowerCase();
    const isPRO =
      caller.role === 'committee' &&
      (designLower === 'pro' ||
        designLower.startsWith('pro ') ||
        designLower.includes('public relations') ||
        designLower.includes('head of media'));

    if (isPRO) {
      return {
        caller: { role: 'committee', designation: caller.designation || 'PRO', name: caller.name },
        privacyBoundary: 'Media & Communications scope ONLY (PRO). Do not disclose private finances.',
        batchDirectory,
        sharedBatchData: sharedSummary,
      };
    }

    const totalDemandsInr = fees.reduce((s, f) => {
      const targetCount = f.target === 'all' ? students.length : f.studentIds?.length || 0;
      return s + Number(f.amount || 0) * targetCount;
    }, 0);
    const totalCollectedInr = feePayments
      .filter((p) => p.status === 'Paid')
      .reduce((s, p) => s + Number(p.amountPaid || 0), 0);
    const totalExpensesInr = expenses.reduce((s, e) => s + Number(e.amount || 0), 0);
    const totalDepositsInr = fundDeposits.reduce((s, d) => s + Number(d.amount || 0), 0);
    const classFundBalanceInr = Math.max(0, totalCollectedInr + totalDepositsInr - totalExpensesInr);
    const teacherGivenInr = teacherFinance
      .filter((e) => e.entryKind === 'given')
      .reduce((s, e) => s + (e.operation === '+' ? Number(e.amount || 0) : -Number(e.amount || 0)), 0);

    const compactStudentRoster = students.map((s) => ({
      rollNo: s.rollNo,
      name: s.name,
      rewardPoints: Number(s.rewardPoints || 0),
      attendanceCount: Number(s.attendanceCount || 0),
      dateOfBirth: s.dateOfBirth || '',
      status: s.status || 'active',
    }));

    const topPointStudents = [...students]
      .sort((a, b) => Number(b.rewardPoints || 0) - Number(a.rewardPoints || 0))
      .slice(0, 5)
      .map((s) => ({ name: s.name, rollNo: s.rollNo, points: Number(s.rewardPoints || 0) }));

    const pendingPointRequestsList = pointRequests.filter((r) => r.status === 'pending');
    const openInquiriesList = inquiries.filter((i) => i.status === 'open');

    if (caller.role === 'teacher') {
      const teacherProfile =
        teachers.find((t) => t.id === caller.userId) ||
        teachers.find((t) => t.name.toLowerCase() === caller.name.toLowerCase());

      return {
        caller: {
          role: 'teacher',
          name: teacherProfile?.name || caller.name,
          designation: teacherProfile?.designation || caller.designation || 'Class Teacher',
          department: teacherProfile?.department || '9th Batch',
        },
        roleFocus:
          'Class Teacher classroom workspace: student academic progress, assignment submissions, reward points, classroom attendance, Studying System library, open student inquiries, monthly Core Committee reports, and read-only class fund overview.',
        batchDirectory,
        teacherClassroomMetrics: {
          totalStudents: students.length,
          activeStudents: students.filter((s) => s.status !== 'suspended').length,
          assignmentsAndProgramsCount: assignments.length,
          assignmentSubmissionSummary: assignments.slice(0, 8).map((a) => ({
            title: a.title,
            subject: a.subject,
            dueDate: a.dueDate,
            submissionsCount: a.submissions?.length || 0,
          })),
          totalRewardsAwardedCount: rewards.length,
          totalRewardPointsDistributed: rewards.reduce((s, r) => s + Number(r.points || 0), 0),
          totalDigitalBadges: digitalBadges.length,
          totalCertificates: certificates.length,
          pendingPointRequestsCount: pendingPointRequestsList.length,
          pendingPointRequests: pendingPointRequestsList.slice(0, 6).map((r) => ({
            studentName: r.studentName,
            reason: r.reason,
            pointsRequested: r.pointsRequested,
          })),
          openInquiriesCount: openInquiriesList.length,
          openInquiries: openInquiriesList.slice(0, 6).map((i) => ({
            studentName: i.studentName,
            subject: i.subject,
          })),
          monthlyReportsCount: monthlyReports.length,
          attendanceLogsCount: effectiveAttendance.length,
          topPointStudents,
          studentRosterSummary: compactStudentRoster,
        },
        readOnlyClassFinanceOverviewInINR: {
          feesConfiguredCount: fees.length,
          totalCollectedInr,
          totalExpensesInr,
          classFundBalanceInr,
          teacherGivenInr,
        },
        sharedBatchData: sharedSummary,
      };
    }

    if (caller.role === 'admin') {
      return {
        caller: {
          role: 'admin',
          name: adminObj?.name || caller.name,
          designation: 'Class Administrator',
        },
        roleFocus:
          'Executive Administrator governance scope: system-wide roster operations, configured fee demands/collections/deposits/expenses, emergency broadcast state, inquiries, monthly reports, and full portal oversight.',
        batchDirectory,
        adminExecutiveMetrics: {
          totalStudents: students.length,
          activeStudents: students.filter((s) => s.status !== 'suspended').length,
          suspendedStudents: students.filter((s) => s.status === 'suspended').length,
          teachersCount: teachers.length,
          committeeMembersCount: committeeMembers.length,
          totalRewardsAwardedCount: rewards.length,
          totalDigitalBadges: digitalBadges.length,
          totalCertificates: certificates.length,
          totalMonthlyReports: monthlyReports.length,
          attendanceLogsCount: effectiveAttendance.length,
          pendingPointRequestsCount: pendingPointRequestsList.length,
          openInquiriesCount: openInquiriesList.length,
          openInquiries: openInquiriesList.slice(0, 6).map((i) => ({
            studentName: i.studentName,
            subject: i.subject,
          })),
          activeEmergencyBroadcast: activeEmergency,
          topPointStudents,
          studentRosterSummary: compactStudentRoster,
        },
        najahFinanceExecutiveLedgerInINR: {
          feesConfiguredCount: fees.length,
          configuredFees: fees.slice(0, 8).map((f) => ({
            title: f.title,
            amountInr: f.amount,
            dueDate: f.dueDate,
          })),
          totalDemandsInr,
          totalCollectedInr,
          totalDepositsInr,
          totalExpensesInr,
          classFundBalanceInr,
          teacherGivenInr,
        },
        sharedBatchData: sharedSummary,
      };
    }

    return {
      caller: { role: caller.role, designation: caller.designation || 'Core Committee', name: caller.name },
      roleFocus:
        'Core Committee operational scope: student operations, schedules, events, inquiries, reports, and class fund management.',
      batchDirectory,
      classroomMetrics: {
        totalStudents: students.length,
        activeStudents: students.filter((s) => s.status !== 'suspended').length,
        totalRewardsAwardedCount: rewards.length,
        totalDigitalBadges: digitalBadges.length,
        totalCertificates: certificates.length,
        totalMonthlyReports: monthlyReports.length,
        attendanceLogsCount: effectiveAttendance.length,
        pendingPointRequestsCount: pendingPointRequestsList.length,
        openInquiriesCount: openInquiriesList.length,
        topPointStudents,
        studentRosterSummary: compactStudentRoster,
      },
      najahFinanceOverviewInINR: {
        feesConfiguredCount: fees.length,
        configuredFees: fees.slice(0, 8).map((f) => ({
          title: f.title,
          amountInr: f.amount,
          dueDate: f.dueDate,
        })),
        totalDemandsInr,
        totalCollectedInr,
        totalDepositsInr,
        totalExpensesInr,
        classFundBalanceInr,
        teacherGivenInr,
      },
      sharedBatchData: sharedSummary,
    };
  };

  app.post('/api/robot/ask', async (req, res) => {
    const caller = extractBearerCaller(req);
    if (!caller) {
      return res.status(401).json({
        success: false,
        message: 'Please sign in again to authenticate your session with NAJAH Robot.',
      });
    }

    const { question, history, portalSnapshot } = req.body || {};
    if (typeof question !== 'string' || !question.trim() || question.trim().length > 2000) {
      return res.status(400).json({
        success: false,
        message: 'Please enter a valid question (up to 2000 characters).',
      });
    }

    const apiKey = (process.env.GEMINI_API_KEY || '').trim();
    if (!apiKey) {
      return res.status(503).json({
        success: false,
        message: 'NAJAH Robot AI is not configured on the server yet (GEMINI_API_KEY missing).',
      });
    }

    try {
      const scopedContext = buildScopedPortalContextForCaller(
        caller,
        portalSnapshot && typeof portalSnapshot === 'object'
          ? (portalSnapshot as Record<string, unknown>)
          : undefined
      );
      const ai = new GoogleGenAI({
        apiKey,
        httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
      });

      const systemInstruction = [
        'You are NAJAH Robot, the portal data & study assistant inside the NAJAH 9th Batch Portal.',
        'CRITICAL RESPONSE RULES — FOLLOW WITHOUT EXCEPTION:',
        '1. BE CONCISE AND DIRECT: Answer immediately in 1 to 4 short sentences or up to 5 crisp numbered/bulleted lines. Never pad responses with conversational filler.',
        '2. NO CONVERSATIONAL FLUFF: Do NOT output greetings ("Hello!"), pleasantries ("Sure!", "Great question!"), meta-phrases ("According to your portal context..."), or closing offers ("Let me know if you need more help!").',
        '3. NEVER ASK FOLLOW-UP OR CLARIFYING QUESTIONS: Always deliver a direct, complete, self-contained answer on the first turn.',
        '4. ROLE-SCOPED ANSWERS: Query only the active signed-in caller context (Teacher vs Admin vs Student vs Committee) provided in the JSON below and tailor numbers/summaries to their roleFocus.',
        '5. Respect privacyBoundary strictly: for a student caller, never reveal or invent another student\'s private fees, points, attendance, or records. Never reveal Admin\'s private personal email (turtlebuilder.tech@gmail.com) to students, core committees, or teachers.',
        '6. If a list in the context has 0 items (such as upcomingEventsCount: 0, latestNoticesCount: 0, or totalMaterials: 0), state directly that none have been added yet.',
        '7. For academic or study questions (Math, Science, Arabic, Islamic Studies, History, English, coding), give a clear, concise explanation or worked answer.',
        '8. Use INR (₹) for currency amounts. Use clean plain text without raw markdown asterisks (**).',
        `9. When anyone asks for Admin contact details, provide ${ADMIN_PUBLIC_CONTACT_EMAIL} and +91 9740261698.`,
        '',
        `SIGNED-IN USER PORTAL CONTEXT:\n${JSON.stringify(scopedContext, null, 2)}`,
      ].join('\n');

      // Enforce strictly alternating user/model turns ending with model before appending the new user turn
      const sanitizedHistory: Array<{ role: 'user' | 'model'; parts: Array<{ text: string }> }> = [];
      if (Array.isArray(history)) {
        for (const item of history.slice(-8)) {
          if (
            item &&
            (item.role === 'user' || item.role === 'model') &&
            typeof item.text === 'string' &&
            item.text.trim()
          ) {
            const expectedNextRole = sanitizedHistory.length % 2 === 0 ? 'user' : 'model';
            if (item.role === expectedNextRole) {
              sanitizedHistory.push({
                role: item.role,
                parts: [{ text: item.text.trim().slice(0, 1500) }],
              });
            }
          }
        }
        if (sanitizedHistory.length > 0 && sanitizedHistory[sanitizedHistory.length - 1].role === 'user') {
          sanitizedHistory.pop();
        }
      }

      const extractErrStatus = (err: unknown): number => {
        const anyErr = err as { status?: number; code?: number; message?: string } | null;
        if (typeof anyErr?.status === 'number') return anyErr.status;
        if (typeof anyErr?.code === 'number') return anyErr.code;
        const msg = String(anyErr?.message || '');
        if (msg.includes('429') || msg.includes('RESOURCE_EXHAUSTED')) return 429;
        if (msg.includes('403') || msg.includes('PERMISSION_DENIED')) return 403;
        if (msg.includes('404') || msg.includes('NOT_FOUND')) return 404;
        if (msg.includes('400') || msg.includes('API_KEY_INVALID')) return 400;
        return 500;
      };

      const callGeminiModel = async (model: string, useLowThinking: boolean): Promise<string> => {
        const response = await ai.models.generateContent({
          model,
          contents: [
            ...sanitizedHistory,
            { role: 'user', parts: [{ text: question.trim() }] },
          ],
          config: {
            systemInstruction,
            ...(useLowThinking ? { thinkingConfig: { thinkingLevel: ThinkingLevel.LOW } } : {}),
          },
        });
        return response.text?.trim() || '';
      };

      let answer = '';
      let lastErr: unknown = null;
      let lastStatus = 500;

      // Primary model: gemini-4-hydrogen (retry once only on transient 5xx/empty, never on 429/4xx)
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          const candidateText = await callGeminiModel('gemini-4-hydrogen', true);
          if (candidateText) {
            answer = candidateText;
            break;
          }
          lastStatus = 502;
        } catch (err) {
          lastErr = err;
          lastStatus = extractErrStatus(err);
          if (lastStatus === 429 || lastStatus === 400 || lastStatus === 401 || lastStatus === 403 || lastStatus === 404) {
            break;
          }
        }
        if (attempt === 0) {
          await new Promise((resolve) => setTimeout(resolve, 350));
        }
      }

      // If gemini-4-hydrogen hit per-model free-tier 429 quota, try real gemini-3.1-flash-lite once
      if (!answer && lastStatus === 429) {
        try {
          const fallbackText = await callGeminiModel('gemini-3.1-flash-lite', false);
          if (fallbackText) {
            answer = fallbackText;
          }
        } catch (fallbackErr) {
          lastErr = fallbackErr;
          lastStatus = extractErrStatus(fallbackErr);
        }
      }

      if (!answer) {
        if (lastStatus === 429) {
          console.warn('[NAJAH Robot] Gemini free-tier quota exhausted (429).');
          return res.status(429).json({
            success: false,
            message:
              'Daily free-tier Gemini API limit has been reached on this API key. Please try again later or select a billing-enabled API key in Settings > Secrets to increase your quota.',
          });
        }
        if (lastStatus === 400 || lastStatus === 403) {
          console.warn('[NAJAH Robot] Gemini API key authorization issue:', lastStatus);
          return res.status(lastStatus).json({
            success: false,
            message:
              'Gemini API key authorization failed. Please check or update your API key in Settings > Secrets.',
          });
        }
        if (lastErr) {
          console.warn('[NAJAH Robot] Gemini upstream unavailable:', lastStatus, (lastErr as any)?.message || '');
        }
        return res.status(502).json({
          success: false,
          message: 'NAJAH Robot could not generate a response right now. Please try again in a moment.',
        });
      }

      return res.json({ success: true, answer });
    } catch (err: any) {
      console.warn('[NAJAH Robot] Unexpected robot error:', err?.status || '', err?.message || err);
      return res.status(502).json({
        success: false,
        message: 'NAJAH Robot could not generate a response right now. Please try again in a moment.',
      });
    }
  });

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'NAJAH Student Portal Backend', timestamp: new Date().toISOString() });
  });

  wss.on('connection', (ws) => {
    ws.send(JSON.stringify({ type: 'emergency:init', broadcast: emergencyBroadcastStore }));
    ws.send(JSON.stringify({ type: 'presence:sync', presence: serializePresence() }));
    const sanitizedModules: Record<string, StoredModuleEntry> = {};
    for (const [k, entry] of Object.entries(portalModulesStore)) {
      sanitizedModules[k] = {
        version: entry.version,
        updatedAt: entry.updatedAt,
        value: sanitizeModuleForViewer(k, entry.value, null),
      };
    }
    ws.send(JSON.stringify({ type: 'portal:init', version: portalStateVersion, modules: sanitizedModules }));

    const detachPresenceForSocket = () => {
      const prevIdentity = wsIdentityMap.get(ws);
      if (!prevIdentity) return;
      const existing = presenceStore.get(prevIdentity.userId);
      if (existing) {
        const nextCount = Math.max(0, existing.socketCount - 1);
        if (nextCount === 0) {
          presenceStore.delete(prevIdentity.userId);
        } else {
          presenceStore.set(prevIdentity.userId, { ...existing, socketCount: nextCount });
        }
        broadcastPresence();
      }
    };

    ws.on('close', () => {
      detachPresenceForSocket();
      wsIdentityMap.delete(ws);
    });

    ws.on('message', (raw) => {
      try {
        const data = JSON.parse(raw.toString());
        if (!data || typeof data.type !== 'string') return;

        if (data.type === 'chat:auth') {
          const userId = typeof data.userId === 'string' ? data.userId.trim() : '';
          const role = data.role;
          const prevIdentity = wsIdentityMap.get(ws);
          if (prevIdentity && prevIdentity.userId !== userId) {
            detachPresenceForSocket();
          }

          if (userId && (role === 'admin' || role === 'teacher' || role === 'committee' || role === 'student')) {
            const identity: SocketIdentity = { userId, role };
            const isSameUser = prevIdentity?.userId === userId;
            wsIdentityMap.set(ws, identity);

            const status: 'online' | 'away' = data.status === 'away' ? 'away' : 'online';
            const existing = presenceStore.get(userId);
            presenceStore.set(userId, {
              userId,
              role,
              status,
              lastActiveAt: new Date().toISOString(),
              socketCount: isSameUser && existing ? existing.socketCount : (existing?.socketCount || 0) + 1,
            });
            broadcastPresence();

            ws.send(
              JSON.stringify({
                type: 'chat:init',
                messages: filterMessagesForIdentity(chatMessagesStore, identity),
              })
            );
            if (role === 'admin' && portalModulesStore.admin?.value) {
              ws.send(
                JSON.stringify({
                  type: 'portal:module_updated',
                  moduleKey: 'admin',
                  version: portalModulesStore.admin.version,
                  updatedAt: portalModulesStore.admin.updatedAt,
                  value: sanitizeModuleForViewer('admin', portalModulesStore.admin.value, 'admin'),
                })
              );
            }
          } else {
            detachPresenceForSocket();
            wsIdentityMap.delete(ws);
          }
          return;
        }

        if (data.type === 'presence:update') {
          const socketIdentity = wsIdentityMap.get(ws);
          if (!socketIdentity) return;
          const status: 'online' | 'away' = data.status === 'away' ? 'away' : 'online';
          const existing = presenceStore.get(socketIdentity.userId);
          presenceStore.set(socketIdentity.userId, {
            userId: socketIdentity.userId,
            role: socketIdentity.role,
            status,
            lastActiveAt: new Date().toISOString(),
            socketCount: existing?.socketCount || 1,
          });
          broadcastPresence();
          return;
        }

        if (data.type === 'chat:send' && data.message?.id) {
          const rawMsg = data.message as ServerChatMessage;
          const socketIdentity = wsIdentityMap.get(ws);
          const effectiveRole = socketIdentity?.role || rawMsg.senderRole;
          if (!canRoleSendToChannel(rawMsg.receiverId, effectiveRole)) {
            return;
          }
          const normalizedMsg: ServerChatMessage = {
            ...rawMsg,
            deletedBy: Array.isArray(rawMsg.deletedBy)
              ? rawMsg.deletedBy
              : Array.isArray(rawMsg.deletedForUsers)
              ? rawMsg.deletedForUsers
              : [],
          };
          if (!chatMessagesStore.some((m) => m.id === normalizedMsg.id)) {
            chatMessagesStore = [...chatMessagesStore, normalizedMsg];
            schedulePersistSnapshot();
            broadcastMessageScoped('chat:message_created', normalizedMsg, ws);
          }
        } else if (data.type === 'chat:mark_read' && Array.isArray(data.messageIds)) {
          const socketIdentity = wsIdentityMap.get(ws);
          if (!socketIdentity) return;
          const readAt =
            typeof data.readAt === 'string' && data.readAt.trim()
              ? data.readAt.trim()
              : new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
          const receipt: ServerChatReadReceipt = {
            userId: socketIdentity.userId,
            userName:
              typeof data.userName === 'string' && data.userName.trim()
                ? data.userName.trim()
                : socketIdentity.userId,
            role: socketIdentity.role,
            readAt,
          };
          const targetSet = new Set(data.messageIds.map((id: unknown) => String(id)));
          const changedMessages: ServerChatMessage[] = [];

          chatMessagesStore = chatMessagesStore.map((m) => {
            if (!targetSet.has(m.id)) return m;
            if (!isMessageVisibleToIdentity(m, socketIdentity) || m.senderId === socketIdentity.userId) {
              return m;
            }
            const currentReads = m.readBy || [];
            if (currentReads.some((r) => r.userId === socketIdentity.userId)) return m;
            const updated: ServerChatMessage = {
              ...m,
              readBy: [...currentReads, receipt],
            };
            changedMessages.push(updated);
            return updated;
          });

          if (changedMessages.length > 0) schedulePersistSnapshot();
          changedMessages.forEach((updatedMsg) => {
            broadcastMessageScoped('chat:message_updated', updatedMsg);
          });
        } else if (data.type === 'chat:hide' && data.messageId) {
          const socketIdentity = wsIdentityMap.get(ws);
          if (!socketIdentity) return;
          chatMessagesStore = chatMessagesStore.map((m) => {
            if (m.id !== data.messageId) return m;
            const prevDeletedBy = Array.isArray(m.deletedBy)
              ? m.deletedBy
              : Array.isArray(m.deletedForUsers)
              ? m.deletedForUsers
              : [];
            if (prevDeletedBy.includes(socketIdentity.userId)) return m;
            const nextDeletedBy = [...prevDeletedBy, socketIdentity.userId];
            return { ...m, deletedBy: nextDeletedBy, deletedForUsers: nextDeletedBy };
          });
          schedulePersistSnapshot();
          sendScopedInitToUser(socketIdentity.userId);
        } else if (data.type === 'chat:hide_channel' && data.channelOrPeerId) {
          const socketIdentity = wsIdentityMap.get(ws);
          if (!socketIdentity) return;
          const target = String(data.channelOrPeerId);
          const uid = socketIdentity.userId;
          chatMessagesStore = chatMessagesStore.map((m) => {
            const matches =
              target === 'committee-admin'
                ? m.receiverId === 'committee-admin' || m.receiverId === 'committee-internal'
                : isGroupChannelId(target)
                ? m.receiverId === target
                : (m.senderId === target && m.receiverId === uid) ||
                  (m.senderId === uid && m.receiverId === target);
            if (!matches) return m;
            const prevDeletedBy = Array.isArray(m.deletedBy)
              ? m.deletedBy
              : Array.isArray(m.deletedForUsers)
              ? m.deletedForUsers
              : [];
            if (prevDeletedBy.includes(uid)) return m;
            const nextDeletedBy = [...prevDeletedBy, uid];
            return { ...m, deletedBy: nextDeletedBy, deletedForUsers: nextDeletedBy };
          });
          schedulePersistSnapshot();
          sendScopedInitToUser(uid);
        } else if (data.type === 'chat:delete' && data.messageId) {
          const socketIdentity = wsIdentityMap.get(ws);
          const targetMsg = chatMessagesStore.find((m) => m.id === data.messageId);
          if (!targetMsg || !canIdentityGlobalDeleteMessage(targetMsg, socketIdentity)) {
            return;
          }
          chatMessagesStore = chatMessagesStore.filter((m) => m.id !== data.messageId);
          schedulePersistSnapshot();
          broadcast({ type: 'chat:message_deleted', messageId: data.messageId }, ws);
        } else if (data.type === 'chat:react' && data.messageId && data.emoji && data.userId) {
          let updatedMsg: ServerChatMessage | null = null;
          chatMessagesStore = chatMessagesStore.map((m) => {
            if (m.id !== data.messageId) return m;
            const currentReactions = { ...(m.reactions || {}) };
            const userList = currentReactions[data.emoji] || [];
            if (userList.includes(data.userId)) {
              currentReactions[data.emoji] = userList.filter((id) => id !== data.userId);
              if (currentReactions[data.emoji].length === 0) {
                delete currentReactions[data.emoji];
              }
            } else {
              currentReactions[data.emoji] = [...userList, data.userId];
            }
            updatedMsg = { ...m, reactions: currentReactions };
            return updatedMsg;
          });
          if (updatedMsg) {
            schedulePersistSnapshot();
            broadcastMessageScoped('chat:message_updated', updatedMsg, ws);
          }
        } else if (data.type === 'chat:pin' && data.messageId) {
          const socketIdentity = wsIdentityMap.get(ws);
          const fallbackIdentity: SocketIdentity | undefined =
            typeof data.userId === 'string' &&
            data.userId.trim() &&
            (data.role === 'admin' || data.role === 'teacher' || data.role === 'committee' || data.role === 'student')
              ? { userId: data.userId.trim(), role: data.role }
              : undefined;
          const callerIdentity = socketIdentity || fallbackIdentity;
          if (!callerIdentity) return;

          let updatedMsg: ServerChatMessage | null = null;
          chatMessagesStore = chatMessagesStore.map((m) => {
            if (m.id !== data.messageId) return m;
            if (!canIdentityPinMessage(m, callerIdentity)) return m;
            updatedMsg = {
              ...m,
              isPinned: Boolean(data.isPinned),
              pinnedBy: data.isPinned ? data.pinnedBy : undefined,
              pinnedAt: data.isPinned ? data.pinnedAt : undefined,
            };
            return updatedMsg;
          });
          if (updatedMsg) {
            schedulePersistSnapshot();
            broadcastMessageScoped('chat:message_updated', updatedMsg, ws);
          }
        } else if (data.type === 'chat:clear' && data.channelOrPeerId) {
          const target = String(data.channelOrPeerId);
          const socketIdentity = wsIdentityMap.get(ws);
          if (!canIdentityGlobalClearChannel(target, socketIdentity)) {
            return;
          }
          const uid = socketIdentity!.userId;
          if (target === 'committee-admin' || target === 'committee-internal') {
            chatMessagesStore = chatMessagesStore.filter(
              (m) => m.receiverId !== 'committee-admin' && m.receiverId !== 'committee-internal'
            );
          } else if (target === 'teacher-committee' || target === 'committee-desk') {
            chatMessagesStore = chatMessagesStore.filter((m) => m.receiverId !== target);
          } else {
            chatMessagesStore = chatMessagesStore.filter(
              (m) =>
                !(
                  (m.senderId === target && m.receiverId === uid) ||
                  (m.senderId === uid && m.receiverId === target)
                )
            );
          }
          schedulePersistSnapshot();
          broadcastScopedInitAll();
        } else if (data.type === 'chat:sync' && Array.isArray(data.messages)) {
          let addedAny = false;
          for (const rawMsg of data.messages as ServerChatMessage[]) {
            if (rawMsg?.id && !chatMessagesStore.some((m) => m.id === rawMsg.id)) {
              const normalizedMsg: ServerChatMessage = {
                ...rawMsg,
                deletedBy: Array.isArray(rawMsg.deletedBy)
                  ? rawMsg.deletedBy
                  : Array.isArray(rawMsg.deletedForUsers)
                  ? rawMsg.deletedForUsers
                  : [],
              };
              chatMessagesStore = [...chatMessagesStore, normalizedMsg];
              addedAny = true;
            }
          }
          if (addedAny) {
            schedulePersistSnapshot();
            broadcastScopedInitAll();
          }
        } else if (data.type === 'emergency:update' && data.broadcast && typeof data.broadcast === 'object') {
          const b = data.broadcast as Partial<ServerEmergencyBroadcast>;
          const nowIso = new Date().toISOString();
          const active = Boolean(b.active);
          emergencyBroadcastStore = {
            active,
            id: typeof b.id === 'string' && b.id.trim() ? b.id.trim() : emergencyBroadcastStore.id,
            title: typeof b.title === 'string' && b.title.trim() ? b.title.trim() : emergencyBroadcastStore.title,
            message: typeof b.message === 'string' && b.message.trim() ? b.message.trim() : emergencyBroadcastStore.message,
            activatedAt: active
              ? emergencyBroadcastStore.active && emergencyBroadcastStore.activatedAt
                ? emergencyBroadcastStore.activatedAt
                : b.activatedAt || nowIso
              : '',
            activatedBy: typeof b.activatedBy === 'string' && b.activatedBy.trim() ? b.activatedBy.trim() : 'Main Administrator',
            updatedAt: nowIso,
          };
          schedulePersistSnapshot();
          broadcast({ type: 'emergency:updated', broadcast: emergencyBroadcastStore }, ws);
        }
      } catch {
        // Ignore malformed socket frames
      }
    });
  });

  server.on('upgrade', (request, socket, head) => {
    const reqUrl = request.url || '';
    const pathname = reqUrl.split('?')[0];
    if (pathname === '/ws/chat') {
      wss.handleUpgrade(request, socket, head, (ws) => {
        wss.emit('connection', ws, request);
      });
    }
  });

  const isDev = process.env.NODE_ENV !== 'production';

  if (isDev) {
    process.env.DISABLE_HMR = 'true';
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false, ws: false },
      appType: 'spa',
    });
    // Prevent Vite's @vite/client from opening a failing WebSocket to port 24678 behind Cloud Run proxy
    app.get('/@vite/client', (_req, res) => {
      res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache');
      res.send(
        'const sheetsMap = new Map();\\n' +
        'const linkSheetsMap = new Map();\\n' +
        'if ("document" in globalThis) {\\n' +
        '  document.querySelectorAll("style[data-vite-dev-id]").forEach((el) => {\\n' +
        '    sheetsMap.set(el.getAttribute("data-vite-dev-id"), el);\\n' +
        '  });\\n' +
        '  document.querySelectorAll(\'link[rel="stylesheet"][data-vite-dev-id]\').forEach((el) => {\\n' +
        '    linkSheetsMap.set(el.getAttribute("data-vite-dev-id"), el);\\n' +
        '  });\\n' +
        '}\\n' +
        'let lastInsertedStyle;\\n' +
        'function updateStyle(id, content) {\\n' +
        '  if (linkSheetsMap.has(id)) return;\\n' +
        '  let style = sheetsMap.get(id);\\n' +
        '  if (!style) {\\n' +
        '    style = document.createElement("style");\\n' +
        '    style.setAttribute("type", "text/css");\\n' +
        '    style.setAttribute("data-vite-dev-id", id);\\n' +
        '    style.textContent = content;\\n' +
        '    if (!lastInsertedStyle) {\\n' +
        '      document.head.appendChild(style);\\n' +
        '      setTimeout(() => { lastInsertedStyle = undefined; }, 0);\\n' +
        '    } else {\\n' +
        '      lastInsertedStyle.insertAdjacentElement("afterend", style);\\n' +
        '    }\\n' +
        '    lastInsertedStyle = style;\\n' +
        '  } else if (style.textContent !== content) {\\n' +
        '    style.textContent = content;\\n' +
        '  }\\n' +
        '  sheetsMap.set(id, style);\\n' +
        '}\\n' +
        'function removeStyle(id) {\\n' +
        '  if (linkSheetsMap.has(id)) {\\n' +
        '    document.querySelectorAll(\'link[rel="stylesheet"][data-vite-dev-id="\' + CSS.escape(id) + \'"]\').forEach((el) => el.remove());\\n' +
        '    linkSheetsMap.delete(id);\\n' +
        '  }\\n' +
        '  const style = sheetsMap.get(id);\\n' +
        '  if (style) {\\n' +
        '    document.head.removeChild(style);\\n' +
        '    sheetsMap.delete(id);\\n' +
        '  }\\n' +
        '}\\n' +
        'function createHotContext() {\\n' +
        '  return {\\n' +
        '    data: {},\\n' +
        '    accept() {},\\n' +
        '    acceptExports() {},\\n' +
        '    dispose() {},\\n' +
        '    prune() {},\\n' +
        '    invalidate() {},\\n' +
        '    decline() {},\\n' +
        '    on() {},\\n' +
        '    off() {},\\n' +
        '    send() {},\\n' +
        '  };\\n' +
        '}\\n' +
        'function injectQuery(url, queryToInject) {\\n' +
        '  if (url[0] !== "." && url[0] !== "/") return url;\\n' +
        '  const pathname = url.replace(/[?#].*$/, "");\\n' +
        '  const { search, hash } = new URL(url, "http://vite.dev");\\n' +
        '  return pathname + "?" + queryToInject + (search ? "&" + search.slice(1) : "") + (hash || "");\\n' +
        '}\\n' +
        'class ErrorOverlay {}\\n' +
        'export { ErrorOverlay, createHotContext, injectQuery, removeStyle, updateStyle };\\n'
      );
    });
    app.use(vite.middlewares);
  } else {
    app.use(express.static(path.resolve(__dirname, 'dist')));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(__dirname, 'dist', 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`[NAJAH Portal] Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('[NAJAH Portal] Failed to start server:', err);
});
