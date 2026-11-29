const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'uni-project-hub-secret-key';
const DB_FILE = path.join(__dirname, 'data.json');

app.use(cors());
app.use(express.json());

const VALID_TABS = [
  'Team 1',
  'Team 2',
  'Team 3',
  'Slide Team',
  'Announcement',
  'Attendence',
  'Code',
  'T or D',
  'Uno',
];

const defaultData = {
  users: [],
  projects: [],
  project_members: [],
  discussions: [],
  comments: [],
  chat_messages: [],
  tab_workspaces: [],
  tasks: [],
  attendance: [],
  seq: {
    users: 1,
    projects: 1,
    project_members: 1,
    discussions: 1,
    comments: 1,
    chat_messages: 1,
    tab_workspaces: 1,
    tasks: 1,
    attendance: 1,
  },
};

function readDB() {
  if (!fs.existsSync(DB_FILE)) {
    fs.writeFileSync(DB_FILE, JSON.stringify(defaultData, null, 2));
    return JSON.parse(JSON.stringify(defaultData));
  }
  const raw = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  return {
    ...defaultData,
    ...raw,
    chat_messages: raw.chat_messages || [],
    tab_workspaces: raw.tab_workspaces || [],
    attendance: raw.attendance || [],
    seq: { ...defaultData.seq, ...(raw.seq || {}) },
  };
}

function writeDB(data) {
  fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
}

function authMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Login required' });

  jwt.verify(token, JWT_SECRET, (err, decoded) => {
    if (err) return res.status(403).json({ message: 'Invalid token' });
    req.user = decoded;
    next();
  });
}

// --- Auth Routes ---
app.post('/api/auth/register', async (req, res) => {
  const { full_name, email, password } = req.body;
  if (!full_name || !email || !password) {
    return res.status(400).json({ message: 'All fields are required' });
  }

  const db = readDB();
  const cleanEmail = email.trim().toLowerCase();
  if (db.users.some((u) => u.email === cleanEmail)) {
    return res.status(409).json({ message: 'Email already registered' });
  }

  const password_hash = await bcrypt.hash(password, 10);
  const user = {
    id: db.seq.users++,
    full_name: full_name.trim(),
    email: cleanEmail,
    password_hash,
    created_at: new Date().toISOString(),
  };

  db.users.push(user);
  writeDB(db);

  const safeUser = { id: user.id, full_name: user.full_name, email: user.email };
  const token = jwt.sign(safeUser, JWT_SECRET, { expiresIn: '7d' });
  res.status(201).json({ user: safeUser, token });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  const db = readDB();
  const cleanEmail = (email || '').trim().toLowerCase();
  const user = db.users.find((u) => u.email === cleanEmail);

  if (!user || !(await bcrypt.compare(password || '', user.password_hash))) {
    return res.status(401).json({ message: 'Invalid email or password' });
  }

  const safeUser = { id: user.id, full_name: user.full_name, email: user.email };
  const token = jwt.sign(safeUser, JWT_SECRET, { expiresIn: '7d' });
  res.json({ user: safeUser, token });
});

// --- Projects Routes ---
app.get('/api/projects', authMiddleware, (req, res) => {
  const db = readDB();
  const memberProjectIds = new Set(
    db.project_members.filter((m) => m.user_id === req.user.id).map((m) => m.project_id)
  );
  const projects = db.projects
    .filter((p) => p.created_by === req.user.id || memberProjectIds.has(p.id))
    .sort((a, b) => b.id - a.id);

  res.json(projects);
});

app.post('/api/projects', authMiddleware, (req, res) => {
  const { title, course_name, description, due_date } = req.body;
  if (!title || !course_name) {
    return res.status(400).json({ message: 'Title and course name are required' });
  }

  const db = readDB();
  const project = {
    id: db.seq.projects++,
    title: title.trim(),
    course_name: course_name.trim(),
    description: (description || '').trim(),
    due_date: due_date || null,
    created_by: req.user.id,
    created_at: new Date().toISOString(),
  };

  db.projects.push(project);
  db.project_members.push({
    id: db.seq.project_members++,
    project_id: project.id,
    user_id: req.user.id,
    role: 'leader',
  });

  writeDB(db);
  res.status(201).json(project);
});

app.post('/api/projects/:projectId/members', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const cleanEmail = (req.body.email || '').trim().toLowerCase();
  const db = readDB();

  const targetUser = db.users.find((u) => u.email === cleanEmail);
  if (!targetUser) {
    return res.status(404).json({ message: 'No registered user found with this email' });
  }

  const exists = db.project_members.some(
    (m) => m.project_id === projectId && m.user_id === targetUser.id
  );
  if (!exists) {
    db.project_members.push({
      id: db.seq.project_members++,
      project_id: projectId,
      user_id: targetUser.id,
      role: 'member',
    });
    writeDB(db);
  }

  res.status(201).json({ message: `Added ${targetUser.full_name} to project` });
});

// --- Tab Workspace (Slide Note, Script, Reference Links) ---
app.get('/api/projects/:projectId/workspace', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const tab = VALID_TABS.includes(req.query.tab) ? req.query.tab : 'Team 1';
  const db = readDB();

  let item = db.tab_workspaces.find((w) => w.project_id === projectId && w.tab === tab);
  if (!item) {
    item = {
      id: 0,
      project_id: projectId,
      tab,
      slide_note: '',
      script_text: '',
      references: [],
      updated_by: '',
      updated_at: null,
    };
  }
  res.json(item);
});

app.put('/api/projects/:projectId/workspace', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const tab = VALID_TABS.includes(req.body.tab) ? req.body.tab : 'Team 1';
  const { slide_note, script_text, references } = req.body;
  const db = readDB();

  let item = db.tab_workspaces.find((w) => w.project_id === projectId && w.tab === tab);
  const cleanRefs = Array.isArray(references)
    ? references
        .map((r) => ({
          id: r.id || Date.now() + '-' + Math.random().toString(36).slice(2, 6),
          label: String(r.label || '').trim(),
          url: String(r.url || '').trim(),
        }))
        .filter((r) => r.url)
    : [];

  if (!item) {
    item = {
      id: db.seq.tab_workspaces++,
      project_id: projectId,
      tab,
      slide_note: String(slide_note || ''),
      script_text: String(script_text || ''),
      references: cleanRefs,
      updated_by: req.user.full_name,
      updated_at: new Date().toISOString(),
    };
    db.tab_workspaces.push(item);
  } else {
    item.slide_note = String(slide_note || '');
    item.script_text = String(script_text || '');
    item.references = cleanRefs;
    item.updated_by = req.user.full_name;
    item.updated_at = new Date().toISOString();
  }

  writeDB(db);
  res.json(item);
});

// --- Tab Chat (စကားပြောမယ့်နေရာ) ---
app.get('/api/projects/:projectId/chat', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const tab = VALID_TABS.includes(req.query.tab) ? req.query.tab : 'Team 1';
  const db = readDB();

  const messages = db.chat_messages
    .filter((m) => m.project_id === projectId && (m.tab || 'Team 1') === tab)
    .sort((a, b) => a.id - b.id);

  res.json(messages);
});

app.post('/api/projects/:projectId/chat', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const tab = VALID_TABS.includes(req.body.tab) ? req.body.tab : 'Team 1';
  const messageText = String(req.body.message || '').trim();
  if (!messageText) {
    return res.status(400).json({ message: 'Message cannot be empty' });
  }

  const db = readDB();
  const msg = {
    id: db.seq.chat_messages++,
    project_id: projectId,
    tab,
    sender_id: req.user.id,
    sender_name: req.user.full_name,
    message: messageText,
    created_at: new Date().toISOString(),
  };

  db.chat_messages.push(msg);
  writeDB(db);
  res.status(201).json(msg);
});

// --- Discussions & Comments Routes (စာဆွေးနွေးမယ့်နေရာ) ---
app.get('/api/projects/:projectId/discussions', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const tab = req.query.tab;
  const db = readDB();
  const userMap = new Map(db.users.map((u) => [u.id, u.full_name]));

  const discussions = db.discussions
    .filter((d) => d.project_id === projectId && (!tab || (d.tab || 'Team 1') === tab))
    .sort((a, b) => b.id - a.id)
    .map((d) => ({
      ...d,
      tab: d.tab || 'Team 1',
      author_name: userMap.get(d.author_id) || 'Member',
      comments: db.comments
        .filter((c) => c.discussion_id === d.id)
        .sort((a, b) => a.id - b.id)
        .map((c) => ({
          ...c,
          author_name: userMap.get(c.author_id) || 'Member',
        })),
    }));

  res.json(discussions);
});

app.post('/api/projects/:projectId/discussions', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const { title, body, resource_link, tab } = req.body;
  if (!title || !body) {
    return res.status(400).json({ message: 'Title and content are required' });
  }

  const selectedTab = VALID_TABS.includes(tab) ? tab : 'Team 1';
  const db = readDB();
  const disc = {
    id: db.seq.discussions++,
    project_id: projectId,
    tab: selectedTab,
    author_id: req.user.id,
    title: title.trim(),
    body: body.trim(),
    resource_link: (resource_link || '').trim() || null,
    created_at: new Date().toISOString(),
  };

  db.discussions.push(disc);
  writeDB(db);

  res.status(201).json({ ...disc, author_name: req.user.full_name, comments: [] });
});

app.post('/api/discussions/:discussionId/comments', authMiddleware, (req, res) => {
  const discussionId = Number(req.params.discussionId);
  const { content } = req.body;
  if (!content || !content.trim()) {
    return res.status(400).json({ message: 'Comment cannot be empty' });
  }

  const db = readDB();
  const comment = {
    id: db.seq.comments++,
    discussion_id: discussionId,
    author_id: req.user.id,
    content: content.trim(),
    created_at: new Date().toISOString(),
  };

  db.comments.push(comment);
  writeDB(db);

  res.status(201).json({ ...comment, author_name: req.user.full_name });
});

// --- Tasks Routes ---
app.get('/api/projects/:projectId/tasks', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const tab = req.query.tab;
  const db = readDB();
  const userMap = new Map(db.users.map((u) => [u.id, u.full_name]));

  const tasks = db.tasks
    .filter((t) => t.project_id === projectId && (!tab || (t.tab || 'Team 1') === tab))
    .sort((a, b) => b.id - a.id)
    .map((t) => ({
      ...t,
      tab: t.tab || 'Team 1',
      assignee_name: userMap.get(t.assigned_to) || 'Member',
    }));

  res.json(tasks);
});

app.post('/api/projects/:projectId/tasks', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const { title, due_date, tab } = req.body;
  if (!title || !title.trim()) {
    return res.status(400).json({ message: 'Task title is required' });
  }

  const selectedTab = VALID_TABS.includes(tab) ? tab : 'Team 1';
  const db = readDB();
  const task = {
    id: db.seq.tasks++,
    project_id: projectId,
    tab: selectedTab,
    assigned_to: req.user.id,
    title: title.trim(),
    status: 'todo',
    due_date: due_date || null,
    created_at: new Date().toISOString(),
  };

  db.tasks.push(task);
  writeDB(db);

  res.status(201).json({ ...task, assignee_name: req.user.full_name });
});

app.patch('/api/tasks/:taskId/status', authMiddleware, (req, res) => {
  const taskId = Number(req.params.taskId);
  const { status } = req.body;
  if (!['todo', 'in_progress', 'done'].includes(status)) {
    return res.status(400).json({ message: 'Invalid status' });
  }

  const db = readDB();
  const task = db.tasks.find((t) => t.id === taskId);
  if (!task) return res.status(404).json({ message: 'Task not found' });

  task.status = status;
  writeDB(db);
  res.json(task);
});

// --- Attendance Routes ---
app.get('/api/projects/:projectId/attendance', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const db = readDB();
  const records = db.attendance
    .filter((a) => a.project_id === projectId)
    .sort((a, b) => b.id - a.id);
  res.json(records);
});

app.post('/api/projects/:projectId/attendance', authMiddleware, (req, res) => {
  const projectId = Number(req.params.projectId);
  const { member_name, session_date, status, note } = req.body;
  if (!member_name || !member_name.trim()) {
    return res.status(400).json({ message: 'Member name is required' });
  }

  const validStatus = ['Present', 'Late', 'Absent'].includes(status) ? status : 'Present';
  const db = readDB();
  const record = {
    id: db.seq.attendance++,
    project_id: projectId,
    member_name: member_name.trim(),
    session_date: session_date || new Date().toISOString().slice(0, 10),
    status: validStatus,
    note: (note || '').trim(),
    recorded_by: req.user.full_name,
    created_at: new Date().toISOString(),
  };

  db.attendance.push(record);
  writeDB(db);
  res.status(201).json(record);
});

// --- Frontend Single-Page UI ---
app.use((req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Uni Project Hub</title>
  <script src="https://cdn.tailwindcss.com"></script>
  <script crossorigin src="https://unpkg.com/react@18/umd/react.development.js"></script>
  <script crossorigin src="https://unpkg.com/react-dom@18/umd/react-dom.development.js"></script>
  <script src="https://unpkg.com/@babel/standalone/babel.min.js"></script>
</head>
<body class="bg-slate-100 text-slate-900">
  <div id="root"></div>

  <script type="text/babel">
    const { useState, useEffect } = React;

    const TABS = [
      'Team 1',
      'Team 2',
      'Team 3',
      'Slide Team',
      'Announcement',
      'Attendence',
      'Code',
      'T or D',
      'Uno',
    ];

    const TRUTHS = [
      'What part of this group project are you most excited to build?',
      'Which bug or task took you the longest to figure out this week?',
      'What is one new skill or tool you learned while working on this project?',
    ];

    const DARES = [
      'Share a 2-sentence summary of your current task progress with the team.',
      'Post a helpful tip, shortcut, or reference link in the Code or Discussion tab.',
      'Give a shout-out to one teammate for their work this week.',
    ];

    const UNO_COLORS = ['red', 'yellow', 'green', 'blue'];
    const UNO_VALUES = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];
    const COLOR_STYLES = {
      red: 'bg-red-500 text-white border-red-600',
      yellow: 'bg-amber-400 text-slate-900 border-amber-500',
      green: 'bg-emerald-500 text-white border-emerald-600',
      blue: 'bg-blue-500 text-white border-blue-600',
    };

    function createDeck() {
      const deck = [];
      for (const color of UNO_COLORS) {
        for (const value of UNO_VALUES) {
          deck.push({ id: color + '-' + value + '-' + Math.random().toString(36).slice(2, 7), color, value });
        }
      }
      for (let i = deck.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [deck[i], deck[j]] = [deck[j], deck[i]];
      }
      return deck;
    }

    function App() {
      const [token, setToken] = useState(localStorage.getItem('uph_token') || '');
      const [user, setUser] = useState(JSON.parse(localStorage.getItem('uph_user') || 'null'));

      const [isRegister, setIsRegister] = useState(false);
      const [authForm, setAuthForm] = useState({ full_name: '', email: '', password: '' });
      const [authError, setAuthError] = useState('');

      const [projects, setProjects] = useState([]);
      const [selectedProject, setSelectedProject] = useState(null);
      const [newProject, setNewProject] = useState({ title: '', course_name: '', description: '', due_date: '' });
      const [memberEmail, setMemberEmail] = useState('');
      const [memberMsg, setMemberMsg] = useState('');

      const [activeTab, setActiveTab] = useState('Team 1');

      // Slide Note, Script, Reference Links per Tab
      const [slideNote, setSlideNote] = useState('');
      const [scriptText, setScriptText] = useState('');
      const [references, setReferences] = useState([]);
      const [refInput, setRefInput] = useState({ label: '', url: '' });
      const [saveMsg, setSaveMsg] = useState('');
      const [updatedInfo, setUpdatedInfo] = useState('');

      // Live Chat per Tab (စကားပြောမယ့်နေရာ)
      const [chatMessages, setChatMessages] = useState([]);
      const [chatInput, setChatInput] = useState('');

      // Discussions & Comments per Tab (စာဆွေးနွေးမယ့်နေရာ)
      const [discussions, setDiscussions] = useState([]);
      const [newDisc, setNewDisc] = useState({ title: '', body: '', resource_link: '' });
      const [commentInputs, setCommentInputs] = useState({});

      // Tasks per Tab
      const [tasks, setTasks] = useState([]);
      const [newTask, setNewTask] = useState({ title: '', due_date: '' });

      // Attendance
      const [attendance, setAttendance] = useState([]);
      const [attForm, setAttForm] = useState({
        member_name: '',
        session_date: new Date().toISOString().slice(0, 10),
        status: 'Present',
        note: '',
      });

      // T or D
      const [todPrompt, setTodPrompt] = useState('');

      // UNO Mini Game
      const [unoDeck, setUnoDeck] = useState([]);
      const [playerHand, setPlayerHand] = useState([]);
      const [botHand, setBotHand] = useState([]);
      const [discardCard, setDiscardCard] = useState(null);
      const [unoStatus, setUnoStatus] = useState('Click "New UNO Match" to start!');

      const headers = {
        'Content-Type': 'application/json',
        Authorization: 'Bearer ' + token,
      };

      async function handleAuth(e) {
        e.preventDefault();
        setAuthError('');
        const url = isRegister ? '/api/auth/register' : '/api/auth/login';
        try {
          const res = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(authForm),
          });
          const data = await res.json();
          if (!res.ok) return setAuthError(data.message || 'Failed');
          localStorage.setItem('uph_token', data.token);
          localStorage.setItem('uph_user', JSON.stringify(data.user));
          setToken(data.token);
          setUser(data.user);
        } catch {
          setAuthError('Server connection error');
        }
      }

      function logout() {
        localStorage.removeItem('uph_token');
        localStorage.removeItem('uph_user');
        setToken('');
        setUser(null);
        setSelectedProject(null);
      }

      async function loadProjects() {
        if (!token) return;
        const res = await fetch('/api/projects', { headers });
        if (res.ok) {
          const list = await res.json();
          setProjects(list);
          if (list.length > 0 && !selectedProject) {
            setSelectedProject(list[0]);
          }
        }
      }

      async function loadTabData(projectId, tabName) {
        if (!token || !projectId) return;
        setSaveMsg('');
        const encodedTab = encodeURIComponent(tabName);

        const [wRes, cRes] = await Promise.all([
          fetch('/api/projects/' + projectId + '/workspace?tab=' + encodedTab, { headers }),
          fetch('/api/projects/' + projectId + '/chat?tab=' + encodedTab, { headers }),
        ]);

        if (wRes.ok) {
          const w = await wRes.json();
          setSlideNote(w.slide_note || '');
          setScriptText(w.script_text || '');
          setReferences(Array.isArray(w.references) ? w.references : []);
          setUpdatedInfo(w.updated_by ? 'Last saved by ' + w.updated_by : '');
        }
        if (cRes.ok) {
          setChatMessages(await cRes.json());
        }

        if (tabName === 'Attendence') {
          const aRes = await fetch('/api/projects/' + projectId + '/attendance', { headers });
          if (aRes.ok) setAttendance(await aRes.json());
          return;
        }
        if (tabName === 'Uno') return;

        const [dRes, tRes] = await Promise.all([
          fetch('/api/projects/' + projectId + '/discussions?tab=' + encodedTab, { headers }),
          fetch('/api/projects/' + projectId + '/tasks?tab=' + encodedTab, { headers }),
        ]);
        if (dRes.ok) setDiscussions(await dRes.json());
        if (tRes.ok) setTasks(await tRes.json());
      }

      useEffect(() => {
        loadProjects();
      }, [token]);

      useEffect(() => {
        if (selectedProject) {
          loadTabData(selectedProject.id, activeTab);
        }
      }, [selectedProject, activeTab]);

      // Auto-refresh tab chat every 4 seconds
      useEffect(() => {
        if (!token || !selectedProject) return;
        const timer = setInterval(async () => {
          const encodedTab = encodeURIComponent(activeTab);
          const res = await fetch('/api/projects/' + selectedProject.id + '/chat?tab=' + encodedTab, { headers });
          if (res.ok) setChatMessages(await res.json());
        }, 4000);
        return () => clearInterval(timer);
      }, [token, selectedProject, activeTab]);

      async function saveWorkspace(nextRefs = references) {
        if (!selectedProject) return;
        setSaveMsg('Saving...');
        const res = await fetch('/api/projects/' + selectedProject.id + '/workspace', {
          method: 'PUT',
          headers,
          body: JSON.stringify({
            tab: activeTab,
            slide_note: slideNote,
            script_text: scriptText,
            references: nextRefs,
          }),
        });
        if (res.ok) {
          const saved = await res.json();
          setReferences(saved.references || []);
          setUpdatedInfo(saved.updated_by ? 'Last saved by ' + saved.updated_by : '');
          setSaveMsg('Saved!');
          setTimeout(() => setSaveMsg(''), 2500);
        } else {
          setSaveMsg('Failed to save');
        }
      }

      async function handleAddReference(e) {
        e.preventDefault();
        const url = refInput.url.trim();
        if (!url) return;
        const label = refInput.label.trim() || url;
        const nextRefs = [...references, { id: Date.now(), label, url }];
        setReferences(nextRefs);
        setRefInput({ label: '', url: '' });
        await saveWorkspace(nextRefs);
      }

      async function handleRemoveReference(id) {
        const nextRefs = references.filter((r) => r.id !== id);
        setReferences(nextRefs);
        await saveWorkspace(nextRefs);
      }

      async function handleSendChat(e) {
        e.preventDefault();
        const msg = chatInput.trim();
        if (!msg || !selectedProject) return;
        const res = await fetch('/api/projects/' + selectedProject.id + '/chat', {
          method: 'POST',
          headers,
          body: JSON.stringify({ tab: activeTab, message: msg }),
        });
        if (res.ok) {
          const created = await res.json();
          setChatMessages((prev) => [...prev, created]);
          setChatInput('');
        }
      }

      async function createProject(e) {
        e.preventDefault();
        const res = await fetch('/api/projects', {
          method: 'POST',
          headers,
          body: JSON.stringify(newProject),
        });
        if (res.ok) {
          const created = await res.json();
          setProjects((p) => [created, ...p]);
          setSelectedProject(created);
          setNewProject({ title: '', course_name: '', description: '', due_date: '' });
        }
      }

      async function addMember(e) {
        e.preventDefault();
        if (!memberEmail.trim() || !selectedProject) return;
        const res = await fetch('/api/projects/' + selectedProject.id + '/members', {
          method: 'POST',
          headers,
          body: JSON.stringify({ email: memberEmail }),
        });
        const data = await res.json();
        setMemberMsg(data.message || '');
        setMemberEmail('');
      }

      async function createDiscussion(e) {
        e.preventDefault();
        if (!selectedProject) return;
        const res = await fetch('/api/projects/' + selectedProject.id + '/discussions', {
          method: 'POST',
          headers,
          body: JSON.stringify({ ...newDisc, tab: activeTab }),
        });
        if (res.ok) {
          const created = await res.json();
          setDiscussions((d) => [created, ...d]);
          setNewDisc({ title: '', body: '', resource_link: '' });
        }
      }

      async function addComment(e, discId) {
        e.preventDefault();
        const content = (commentInputs[discId] || '').trim();
        if (!content) return;
        const res = await fetch('/api/discussions/' + discId + '/comments', {
          method: 'POST',
          headers,
          body: JSON.stringify({ content }),
        });
        if (res.ok) {
          const c = await res.json();
          setDiscussions((prev) =>
            prev.map((d) => (d.id === discId ? { ...d, comments: [...(d.comments || []), c] } : d))
          );
          setCommentInputs((prev) => ({ ...prev, [discId]: '' }));
        }
      }

      async function createTask(e) {
        e.preventDefault();
        if (!selectedProject) return;
        const res = await fetch('/api/projects/' + selectedProject.id + '/tasks', {
          method: 'POST',
          headers,
          body: JSON.stringify({ ...newTask, tab: activeTab }),
        });
        if (res.ok) {
          const created = await res.json();
          setTasks((t) => [created, ...t]);
          setNewTask({ title: '', due_date: '' });
        }
      }

      async function updateStatus(taskId, status) {
        const res = await fetch('/api/tasks/' + taskId + '/status', {
          method: 'PATCH',
          headers,
          body: JSON.stringify({ status }),
        });
        if (res.ok) {
          setTasks((prev) => prev.map((t) => (t.id === taskId ? { ...t, status } : t)));
        }
      }

      async function addAttendance(e) {
        e.preventDefault();
        if (!selectedProject) return;
        const payload = {
          ...attForm,
          member_name: attForm.member_name.trim() || user?.full_name || 'Member',
        };
        const res = await fetch('/api/projects/' + selectedProject.id + '/attendance', {
          method: 'POST',
          headers,
          body: JSON.stringify(payload),
        });
        if (res.ok) {
          const created = await res.json();
          setAttendance((prev) => [created, ...prev]);
          setAttForm({ ...attForm, member_name: '', note: '' });
        }
      }

      function pickTod(type) {
        const list = type === 'Truth' ? TRUTHS : DARES;
        const item = list[Math.floor(Math.random() * list.length)];
        setTodPrompt(type + ': ' + item);
      }

      function startUnoGame() {
        const deck = createDeck();
        const pHand = deck.splice(0, 7);
        const bHand = deck.splice(0, 7);
        const top = deck.pop();
        setUnoDeck(deck);
        setPlayerHand(pHand);
        setBotHand(bHand);
        setDiscardCard(top);
        setUnoStatus('Your turn! Match color or number.');
      }

      function canPlayCard(card, top) {
        if (!card || !top) return false;
        return card.color === top.color || card.value === top.value;
      }

      function playPlayerCard(card) {
        if (!discardCard || !canPlayCard(card, discardCard)) return;
        const nextPlayer = playerHand.filter((c) => c.id !== card.id);
        let nextDeck = [...unoDeck];
        let nextBot = [...botHand];
        let currentDiscard = card;

        if (nextPlayer.length === 0) {
          setPlayerHand([]);
          setDiscardCard(currentDiscard);
          setUnoStatus('You win! Click "New UNO Match" to play again.');
          return;
        }

        const playableBotIndex = nextBot.findIndex((c) => canPlayCard(c, currentDiscard));
        if (playableBotIndex >= 0) {
          const [botCard] = nextBot.splice(playableBotIndex, 1);
          currentDiscard = botCard;
          if (nextBot.length === 0) {
            setPlayerHand(nextPlayer);
            setBotHand([]);
            setDiscardCard(currentDiscard);
            setUnoDeck(nextDeck);
            setUnoStatus('Bot wins! Click "New UNO Match" to try again.');
            return;
          }
          setUnoStatus('Bot played ' + botCard.color + ' ' + botCard.value + '. Your turn!');
        } else {
          if (nextDeck.length === 0) nextDeck = createDeck();
          nextBot.push(nextDeck.pop());
          setUnoStatus('Bot drew a card. Your turn!');
        }

        setPlayerHand(nextPlayer);
        setBotHand(nextBot);
        setDiscardCard(currentDiscard);
        setUnoDeck(nextDeck);
      }

      function drawPlayerCard() {
        if (!discardCard) return;
        let nextDeck = [...unoDeck];
        if (nextDeck.length === 0) nextDeck = createDeck();
        const drawn = nextDeck.pop();
        const nextPlayer = [...playerHand, drawn];

        let nextBot = [...botHand];
        let currentDiscard = discardCard;
        const playableBotIndex = nextBot.findIndex((c) => canPlayCard(c, currentDiscard));
        if (playableBotIndex >= 0) {
          const [botCard] = nextBot.splice(playableBotIndex, 1);
          currentDiscard = botCard;
          setUnoStatus('You drew a card; bot played ' + botCard.color + ' ' + botCard.value + '.');
        } else {
          if (nextDeck.length === 0) nextDeck = createDeck();
          nextBot.push(nextDeck.pop());
          setUnoStatus('Both drew a card. Your turn!');
        }

        setPlayerHand(nextPlayer);
        setBotHand(nextBot);
        setDiscardCard(currentDiscard);
        setUnoDeck(nextDeck);
      }

      if (!token) {
        return (
          <div className="min-h-screen flex items-center justify-center p-4">
            <div className="w-full max-w-md bg-white rounded-2xl border border-slate-200 p-6 shadow-sm">
              <h1 className="text-2xl font-bold text-indigo-700">Uni Project Hub</h1>
              <p className="text-sm text-slate-600 mt-1">Group Discussion & Task Space</p>
              {authError && <div className="mt-3 p-2.5 rounded bg-red-50 text-red-700 text-sm">{authError}</div>}
              <form onSubmit={handleAuth} className="mt-4 space-y-3">
                {isRegister && (
                  <input
                    type="text"
                    required
                    placeholder="Full Name"
                    value={authForm.full_name}
                    onChange={(e) => setAuthForm({ ...authForm, full_name: e.target.value })}
                    className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                  />
                )}
                <input
                  type="email"
                  required
                  placeholder="Student Email"
                  value={authForm.email}
                  onChange={(e) => setAuthForm({ ...authForm, email: e.target.value })}
                  className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                />
                <input
                  type="password"
                  required
                  placeholder="Password"
                  value={authForm.password}
                  onChange={(e) => setAuthForm({ ...authForm, password: e.target.value })}
                  className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                />
                <button className="w-full bg-indigo-600 hover:bg-indigo-700 text-white py-2 rounded-lg text-sm font-medium">
                  {isRegister ? 'Register' : 'Sign In'}
                </button>
              </form>
              <button
                type="button"
                onClick={() => { setIsRegister(!isRegister); setAuthError(''); }}
                className="mt-4 w-full text-sm text-indigo-600 hover:underline"
              >
                {isRegister ? 'Have an account? Sign In' : 'New student? Register'}
              </button>
            </div>
          </div>
        );
      }

      const showBoard = activeTab !== 'Attendence' && activeTab !== 'Uno';

      return (
        <div className="min-h-screen flex flex-col">
          <header className="bg-white border-b border-slate-200 px-4 py-3 flex items-center justify-between">
            <div>
              <h1 className="font-bold text-lg text-indigo-700">Uni Project Hub</h1>
              <p className="text-xs text-slate-500">Logged in as {user?.full_name} ({user?.email})</p>
            </div>
            <button onClick={logout} className="px-3 py-1.5 text-sm border border-slate-300 rounded-lg hover:bg-slate-50">
              Logout
            </button>
          </header>

          <div className="max-w-7xl w-full mx-auto p-4 grid grid-cols-1 lg:grid-cols-12 gap-4 flex-1">
            {/* Left Sidebar */}
            <aside className="lg:col-span-4 space-y-4">
              <div className="bg-white rounded-xl border border-slate-200 p-4">
                <h2 className="font-semibold mb-2">Projects</h2>
                <div className="space-y-2">
                  {projects.map((p) => (
                    <button
                      key={p.id}
                      onClick={() => setSelectedProject(p)}
                      className={'w-full text-left p-2.5 rounded-lg border text-sm ' + (selectedProject?.id === p.id ? 'bg-indigo-50 border-indigo-400' : 'border-slate-200 hover:bg-slate-50')}
                    >
                      <div className="font-medium">{p.title}</div>
                      <div className="text-xs text-slate-500">{p.course_name}</div>
                    </button>
                  ))}
                  {projects.length === 0 && <p className="text-sm text-slate-500">No projects yet.</p>}
                </div>
              </div>

              <div className="bg-white rounded-xl border border-slate-200 p-4">
                <h2 className="font-semibold mb-2">New Group Project</h2>
                <form onSubmit={createProject} className="space-y-2.5">
                  <input
                    type="text"
                    required
                    placeholder="Project Title"
                    value={newProject.title}
                    onChange={(e) => setNewProject({ ...newProject, title: e.target.value })}
                    className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                  />
                  <input
                    type="text"
                    required
                    placeholder="Course Name"
                    value={newProject.course_name}
                    onChange={(e) => setNewProject({ ...newProject, course_name: e.target.value })}
                    className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                  />
                  <textarea
                    rows="2"
                    placeholder="Project description..."
                    value={newProject.description}
                    onChange={(e) => setNewProject({ ...newProject, description: e.target.value })}
                    className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                  />
                  <input
                    type="date"
                    value={newProject.due_date}
                    onChange={(e) => setNewProject({ ...newProject, due_date: e.target.value })}
                    className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                  />
                  <button className="w-full bg-indigo-600 text-white py-2 rounded-lg text-sm font-medium">
                    + Create Project
                  </button>
                </form>
              </div>
            </aside>

            {/* Main Workspace */}
            <main className="lg:col-span-8">
              {!selectedProject ? (
                <div className="bg-white rounded-xl border border-slate-200 p-8 text-center text-slate-500">
                  Create or select a project to begin.
                </div>
              ) : (
                <div className="space-y-4">
                  {/* Project Info & Member Invite */}
                  <div className="bg-white rounded-xl border border-slate-200 p-4">
                    <span className="text-xs bg-indigo-100 text-indigo-700 px-2 py-0.5 rounded-full">
                      {selectedProject.course_name}
                    </span>
                    <h2 className="text-xl font-bold mt-1">{selectedProject.title}</h2>
                    {selectedProject.description && (
                      <p className="text-sm text-slate-600 mt-1">{selectedProject.description}</p>
                    )}

                    <form onSubmit={addMember} className="mt-3 pt-3 border-t border-slate-100 flex flex-wrap gap-2">
                      <input
                        type="email"
                        placeholder="Teammate registered email..."
                        value={memberEmail}
                        onChange={(e) => setMemberEmail(e.target.value)}
                        className="flex-1 min-w-[180px] border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
                      />
                      <button className="bg-slate-800 text-white px-3 py-1.5 rounded-lg text-sm">Add Member</button>
                    </form>
                    {memberMsg && <p className="text-xs text-emerald-700 mt-1">{memberMsg}</p>}
                  </div>

                  {/* Navigation Tabs */}
                  <div className="bg-white rounded-xl border border-slate-200 p-2 flex flex-wrap gap-1.5">
                    {TABS.map((tabName) => (
                      <button
                        key={tabName}
                        onClick={() => setActiveTab(tabName)}
                        className={
                          'px-3 py-1.5 rounded-lg text-xs sm:text-sm font-medium transition ' +
                          (activeTab === tabName
                            ? 'bg-indigo-600 text-white'
                            : 'bg-slate-100 text-slate-700 hover:bg-slate-200')
                        }
                      >
                        {tabName}
                      </button>
                    ))}
                  </div>

                  {/* Active Tab Banner */}
                  <div className="bg-indigo-50 border border-indigo-200 rounded-xl px-4 py-2.5 flex items-center justify-between">
                    <span className="font-semibold text-sm text-indigo-900">Active Tab: {activeTab}</span>
                    <span className="text-xs text-indigo-700">{selectedProject.title}</span>
                  </div>

                  {/* 1. Slide Note & Script Box (Per Tab) */}
                  <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-semibold text-sm">{activeTab} — Slide Note & Script</h3>
                      <div className="flex items-center gap-2">
                        {updatedInfo && <span className="text-xs text-slate-400">{updatedInfo}</span>}
                        {saveMsg && <span className="text-xs font-medium text-emerald-700">{saveMsg}</span>}
                        <button
                          type="button"
                          onClick={() => saveWorkspace()}
                          className="bg-indigo-600 hover:bg-indigo-700 text-white px-3 py-1.5 rounded-lg text-xs font-medium"
                        >
                          Save Note & Script
                        </button>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                      <div>
                        <label className="block text-xs font-semibold text-slate-600 mb-1">Slide Note</label>
                        <textarea
                          rows="4"
                          placeholder={'Write slide notes for ' + activeTab + '...'}
                          value={slideNote}
                          onChange={(e) => setSlideNote(e.target.value)}
                          className="w-full border border-slate-300 rounded-lg p-2.5 text-sm"
                        />
                      </div>
                      <div>
                        <label className="block text-xs font-semibold text-slate-600 mb-1">Script</label>
                        <textarea
                          rows="4"
                          placeholder={'Write speaking / presentation script for ' + activeTab + '...'}
                          value={scriptText}
                          onChange={(e) => setScriptText(e.target.value)}
                          className="w-full border border-slate-300 rounded-lg p-2.5 text-sm"
                        />
                      </div>
                    </div>
                  </div>

                  {/* 2. Reference Links Box (Per Tab) */}
                  <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
                    <h3 className="font-semibold text-sm">{activeTab} — Reference Links</h3>
                    <form onSubmit={handleAddReference} className="flex flex-wrap gap-2">
                      <input
                        type="text"
                        placeholder="Link title (e.g., Canva Slide, GitHub Repo)"
                        value={refInput.label}
                        onChange={(e) => setRefInput({ ...refInput, label: e.target.value })}
                        className="flex-1 min-w-[160px] border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
                      />
                      <input
                        type="url"
                        required
                        placeholder="https://..."
                        value={refInput.url}
                        onChange={(e) => setRefInput({ ...refInput, url: e.target.value })}
                        className="flex-1 min-w-[200px] border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
                      />
                      <button className="bg-slate-800 hover:bg-slate-900 text-white px-3.5 py-1.5 rounded-lg text-sm font-medium">
                        + Add Link
                      </button>
                    </form>

                    {references.length === 0 ? (
                      <p className="text-xs text-slate-500">No reference links saved for {activeTab} yet.</p>
                    ) : (
                      <div className="space-y-1.5">
                        {references.map((r) => (
                          <div key={r.id} className="flex items-center justify-between gap-2 bg-slate-50 border border-slate-200 rounded-lg px-3 py-2 text-sm">
                            <div className="truncate">
                              <span className="font-medium text-slate-800 mr-2">{r.label}:</span>
                              <a href={r.url} target="_blank" rel="noreferrer" className="text-indigo-600 hover:underline break-all">
                                {r.url}
                              </a>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleRemoveReference(r.id)}
                              className="text-xs text-red-600 hover:underline shrink-0"
                            >
                              Remove
                            </button>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>

                  {/* 3. Live Chat Box — စကားပြောမယ့်နေရာ (Per Tab) */}
                  <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
                    <h3 className="font-semibold text-sm">{activeTab} — Live Chat (စကားပြောမယ့်နေရာ)</h3>
                    <div className="max-h-52 overflow-y-auto space-y-2 bg-slate-50 border border-slate-200 rounded-lg p-3">
                      {chatMessages.length === 0 ? (
                        <p className="text-xs text-slate-500">No chat messages in {activeTab} yet. Say hello!</p>
                      ) : (
                        chatMessages.map((m) => (
                          <div key={m.id} className="bg-white border border-slate-200 rounded-lg px-3 py-2 text-sm">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-indigo-700 text-xs">{m.sender_name}</span>
                              <span className="text-[11px] text-slate-400">
                                {new Date(m.created_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}
                              </span>
                            </div>
                            <p className="text-slate-800 mt-0.5 whitespace-pre-line">{m.message}</p>
                          </div>
                        ))
                      )}
                    </div>

                    <form onSubmit={handleSendChat} className="flex gap-2">
                      <input
                        type="text"
                        placeholder={'Message ' + activeTab + '...'}
                        value={chatInput}
                        onChange={(e) => setChatInput(e.target.value)}
                        className="flex-1 border border-slate-300 rounded-lg px-3 py-2 text-sm"
                      />
                      <button className="bg-indigo-600 hover:bg-indigo-700 text-white px-4 py-2 rounded-lg text-sm font-medium">
                        Send
                      </button>
                    </form>
                  </div>

                  {/* T or D Helper Card */}
                  {activeTab === 'T or D' && (
                    <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
                      <h3 className="font-semibold text-sm">Truth or Dare Generator</h3>
                      <div className="flex gap-2">
                        <button
                          type="button"
                          onClick={() => pickTod('Truth')}
                          className="bg-amber-500 hover:bg-amber-600 text-white px-3.5 py-1.5 rounded-lg text-sm font-medium"
                        >
                          Random Truth
                        </button>
                        <button
                          type="button"
                          onClick={() => pickTod('Dare')}
                          className="bg-rose-600 hover:bg-rose-700 text-white px-3.5 py-1.5 rounded-lg text-sm font-medium"
                        >
                          Random Dare
                        </button>
                      </div>
                      {todPrompt && (
                        <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-sm font-medium text-slate-800">
                          {todPrompt}
                        </div>
                      )}
                    </div>
                  )}

                  {/* Attendance Tab */}
                  {activeTab === 'Attendence' && (
                    <div className="space-y-4">
                      <form onSubmit={addAttendance} className="bg-white rounded-xl border border-slate-200 p-4 grid grid-cols-1 sm:grid-cols-4 gap-2.5">
                        <input
                          type="text"
                          required
                          placeholder="Member Name"
                          value={attForm.member_name}
                          onChange={(e) => setAttForm({ ...attForm, member_name: e.target.value })}
                          className="border border-slate-300 rounded-lg px-3 py-2 text-sm"
                        />
                        <input
                          type="date"
                          value={attForm.session_date}
                          onChange={(e) => setAttForm({ ...attForm, session_date: e.target.value })}
                          className="border border-slate-300 rounded-lg px-3 py-2 text-sm"
                        />
                        <select
                          value={attForm.status}
                          onChange={(e) => setAttForm({ ...attForm, status: e.target.value })}
                          className="border border-slate-300 rounded-lg px-3 py-2 text-sm bg-white"
                        >
                          <option value="Present">Present</option>
                          <option value="Late">Late</option>
                          <option value="Absent">Absent</option>
                        </select>
                        <button className="bg-indigo-600 text-white px-4 py-2 rounded-lg text-sm font-medium">
                          Record
                        </button>
                        <input
                          type="text"
                          placeholder="Optional note (e.g., Morning sync)..."
                          value={attForm.note}
                          onChange={(e) => setAttForm({ ...attForm, note: e.target.value })}
                          className="sm:col-span-4 border border-slate-300 rounded-lg px-3 py-2 text-sm"
                        />
                      </form>

                      <div className="bg-white rounded-xl border border-slate-200 divide-y divide-slate-100">
                        {attendance.map((a) => (
                          <div key={a.id} className="p-3.5 flex flex-wrap items-center justify-between gap-2">
                            <div>
                              <div className="text-sm font-semibold">{a.member_name}</div>
                              <div className="text-xs text-slate-500">
                                Date: {a.session_date} {a.note ? '• ' + a.note : ''}
                              </div>
                            </div>
                            <span
                              className={
                                'text-xs font-medium px-2.5 py-1 rounded-full ' +
                                (a.status === 'Present'
                                  ? 'bg-emerald-100 text-emerald-800'
                                  : a.status === 'Late'
                                  ? 'bg-amber-100 text-amber-800'
                                  : 'bg-red-100 text-red-800')
                              }
                            >
                              {a.status}
                            </span>
                          </div>
                        ))}
                        {attendance.length === 0 && (
                          <p className="p-4 text-sm text-slate-500">No attendance records yet.</p>
                        )}
                      </div>
                    </div>
                  )}

                  {/* UNO Tab */}
                  {activeTab === 'Uno' && (
                    <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <h3 className="font-bold text-base">Mini UNO (vs Bot)</h3>
                          <p className="text-xs text-slate-500">Bot cards remaining: {botHand.length}</p>
                        </div>
                        <button
                          type="button"
                          onClick={startUnoGame}
                          className="bg-indigo-600 hover:bg-indigo-700 text-white px-4 py-2 rounded-lg text-sm font-medium"
                        >
                          New UNO Match
                        </button>
                      </div>

                      <div className="p-3 rounded-lg bg-slate-50 border border-slate-200 text-sm font-medium">
                        {unoStatus}
                      </div>

                      {discardCard && (
                        <div className="flex items-center gap-4">
                          <div>
                            <div className="text-xs text-slate-500 mb-1">Top Card</div>
                            <div
                              className={
                                'w-20 h-28 rounded-xl border-2 flex flex-col items-center justify-center font-bold shadow ' +
                                (COLOR_STYLES[discardCard.color] || 'bg-slate-700 text-white')
                              }
                            >
                              <span className="text-xs uppercase">{discardCard.color}</span>
                              <span className="text-2xl">{discardCard.value}</span>
                            </div>
                          </div>

                          <button
                            type="button"
                            onClick={drawPlayerCard}
                            className="bg-slate-800 hover:bg-slate-900 text-white px-4 py-2.5 rounded-lg text-sm font-medium"
                          >
                            Draw Card
                          </button>
                        </div>
                      )}

                      {playerHand.length > 0 && (
                        <div>
                          <div className="text-xs font-semibold text-slate-600 mb-2">Your Hand ({playerHand.length})</div>
                          <div className="flex flex-wrap gap-2">
                            {playerHand.map((card) => {
                              const playable = canPlayCard(card, discardCard);
                              return (
                                <button
                                  key={card.id}
                                  type="button"
                                  disabled={!playable}
                                  onClick={() => playPlayerCard(card)}
                                  className={
                                    'w-16 h-24 rounded-xl border-2 flex flex-col items-center justify-center font-bold transition ' +
                                    (COLOR_STYLES[card.color] || 'bg-slate-700 text-white') +
                                    (playable ? ' hover:-translate-y-1 cursor-pointer' : ' opacity-45 cursor-not-allowed')
                                  }
                                >
                                  <span className="text-[10px] uppercase">{card.color}</span>
                                  <span className="text-xl">{card.value}</span>
                                </button>
                              );
                            })}
                          </div>
                        </div>
                      )}
                    </div>
                  )}

                  {/* 4. စာဆွေးနွေးမယ့်နေရာ (Discussions & Replies) + Tasks Board */}
                  {showBoard && (
                    <div className="space-y-4">
                      <form onSubmit={createDiscussion} className="bg-white rounded-xl border border-slate-200 p-4 space-y-2.5">
                        <h3 className="font-semibold text-sm">{activeTab} — စာဆွေးနွေးမယ့်နေရာ (New Discussion Topic)</h3>
                        <input
                          type="text"
                          required
                          placeholder="Topic Title"
                          value={newDisc.title}
                          onChange={(e) => setNewDisc({ ...newDisc, title: e.target.value })}
                          className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                        />
                        <textarea
                          rows={activeTab === 'Code' ? '5' : '3'}
                          required
                          placeholder={
                            activeTab === 'Code'
                              ? 'Paste code snippet, technical note, or explanation...'
                              : 'Write discussion points, questions, or updates...'
                          }
                          value={newDisc.body}
                          onChange={(e) => setNewDisc({ ...newDisc, body: e.target.value })}
                          className={
                            'w-full border border-slate-300 rounded-lg px-3 py-2 text-sm ' +
                            (activeTab === 'Code' ? 'font-mono bg-slate-50' : '')
                          }
                        />
                        <input
                          type="url"
                          placeholder="Optional Link (GitHub / Google Drive / Canva / Slides)"
                          value={newDisc.resource_link}
                          onChange={(e) => setNewDisc({ ...newDisc, resource_link: e.target.value })}
                          className="w-full border border-slate-300 rounded-lg px-3 py-2 text-sm"
                        />
                        <button className="bg-indigo-600 text-white px-4 py-2 rounded-lg text-sm font-medium">
                          Post Discussion
                        </button>
                      </form>

                      {discussions.map((d) => (
                        <div key={d.id} className="bg-white rounded-xl border border-slate-200 p-4 space-y-2.5">
                          <div className="flex items-center justify-between gap-2">
                            <h4 className="font-bold">{d.title}</h4>
                            <span className="text-xs bg-slate-100 text-slate-600 px-2 py-0.5 rounded">{d.tab}</span>
                          </div>
                          <p className="text-xs text-slate-500">By {d.author_name}</p>
                          <p
                            className={
                              'text-sm text-slate-700 whitespace-pre-line ' +
                              (activeTab === 'Code' ? 'font-mono bg-slate-50 p-3 rounded-lg border border-slate-200 text-xs' : '')
                            }
                          >
                            {d.body}
                          </p>
                          {d.resource_link && (
                            <a
                              href={d.resource_link}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-block text-xs text-indigo-600 hover:underline break-all"
                            >
                              Link: {d.resource_link}
                            </a>
                          )}
                          <div className="pt-2 border-t border-slate-100 space-y-2">
                            {(d.comments || []).map((c) => (
                              <div key={c.id} className="bg-slate-50 rounded p-2 text-sm">
                                <span className="font-semibold">{c.author_name}: </span>
                                <span>{c.content}</span>
                              </div>
                            ))}
                            <form onSubmit={(e) => addComment(e, d.id)} className="flex gap-2">
                              <input
                                type="text"
                                placeholder="Reply..."
                                value={commentInputs[d.id] || ''}
                                onChange={(e) => setCommentInputs((prev) => ({ ...prev, [d.id]: e.target.value }))}
                                className="flex-1 border border-slate-300 rounded-lg px-3 py-1.5 text-sm"
                              />
                              <button className="bg-slate-800 text-white px-3 py-1.5 rounded-lg text-sm">Reply</button>
                            </form>
                          </div>
                        </div>
                      ))}

                      {/* Tab Tasks Section */}
                      <div className="bg-white rounded-xl border border-slate-200 p-4 space-y-3">
                        <h3 className="font-semibold text-sm">{activeTab} Tasks</h3>
                        <form onSubmit={createTask} className="flex flex-wrap gap-2">
                          <input
                            type="text"
                            required
                            placeholder={'New task for ' + activeTab + '...'}
                            value={newTask.title}
                            onChange={(e) => setNewTask({ ...newTask, title: e.target.value })}
                            className="flex-1 min-w-[180px] border border-slate-300 rounded-lg px-3 py-2 text-sm"
                          />
                          <input
                            type="date"
                            value={newTask.due_date}
                            onChange={(e) => setNewTask({ ...newTask, due_date: e.target.value })}
                            className="border border-slate-300 rounded-lg px-3 py-2 text-sm"
                          />
                          <button className="bg-indigo-600 text-white px-4 py-2 rounded-lg text-sm font-medium">
                            Add Task
                          </button>
                        </form>

                        <div className="divide-y divide-slate-100 border-t border-slate-100">
                          {tasks.map((t) => (
                            <div key={t.id} className="py-2.5 flex items-center justify-between gap-2">
                              <div>
                                <div className={'text-sm font-medium ' + (t.status === 'done' ? 'line-through text-slate-400' : '')}>
                                  {t.title}
                                </div>
                                <div className="text-xs text-slate-500">
                                  {t.assignee_name}{t.due_date ? ' • Due: ' + t.due_date : ''}
                                </div>
                              </div>
                              <select
                                value={t.status}
                                onChange={(e) => updateStatus(t.id, e.target.value)}
                                className="border border-slate-300 rounded-lg px-2.5 py-1 text-xs bg-white"
                              >
                                <option value="todo">To Do</option>
                                <option value="in_progress">In Progress</option>
                                <option value="done">Done</option>
                              </select>
                            </div>
                          ))}
                          {tasks.length === 0 && <p className="py-2 text-sm text-slate-500">No tasks in {activeTab} yet.</p>}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </main>
          </div>
        </div>
      );
    }

    ReactDOM.createRoot(document.getElementById('root')).render(<App />);
  </script>
</body>
</html>`);
});

app.listen(PORT, () => {
  console.log('Uni Project Hub running at http://localhost:' + PORT);
});
