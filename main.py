"""
====================================================
  Secure Data Lakehouse — All-in-One Entry Point
  Run: python main.py
====================================================
"""

import os, shutil, logging, uuid, random
import pandas as pd
import numpy as np
from deltalake import write_deltalake, DeltaTable
from flask import Flask, jsonify, request, Response

# ─────────────────────────────────────────────────
# 1. LOGGING / AUDIT SETUP
# ─────────────────────────────────────────────────
logging.basicConfig(
    filename="audit.log",
    level=logging.INFO,
    format="%(asctime)s - [AUDIT] - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)

# ─────────────────────────────────────────────────
# 2. SECURITY MANAGER (FGAC ENGINE)
# ─────────────────────────────────────────────────
class SecurityManager:
    """
    Fine-Grained Access Control proxy.
    Intercepts every read, enforces CLS (column masking)
    and RLS (row filtering) based on the caller's role,
    and writes every event to audit.log.
    """
    POLICIES = {
        "admin": {
            "hidden_columns": [],
            "row_filter": None,
        },
        "data_analyst": {
            "hidden_columns": ["ssn"],          # CLS: hide PII
            "row_filter": None,
        },
        "regional_analyst": {
            "hidden_columns": ["ssn"],           # CLS: hide PII
            "row_filter": "region == 'US'",      # RLS: US rows only
        },
    }

    def read_secure_table(self, user_name: str, user_role: str, table_path: str) -> pd.DataFrame:
        logging.info(f"User '{user_name}' (Role: '{user_role}') requested access to '{table_path}'")
        print(f"[Security Engine] Validating: {user_name} ({user_role})")

        if user_role not in self.POLICIES:
            logging.warning(f"ACCESS DENIED: Role '{user_role}' unrecognised (user: '{user_name}')")
            raise PermissionError("Access Denied: Unrecognized Role.")

        policy = self.POLICIES[user_role]
        df = DeltaTable(table_path).to_pandas()

        # Row-Level Security
        if policy["row_filter"]:
            print(f"  ↳ RLS applied: {policy['row_filter']}")
            df = df.query(policy["row_filter"]).reset_index(drop=True)

        # Column-Level Security
        if policy["hidden_columns"]:
            print(f"  ↳ CLS applied: hiding {policy['hidden_columns']}")
            df = df.drop(columns=policy["hidden_columns"])

        logging.info(f"ACCESS GRANTED: '{user_name}' read '{table_path}' (RLS/CLS enforced)")
        return df


# ─────────────────────────────────────────────────
# 3. DATA INGESTION (DELTA LAKE)
# ─────────────────────────────────────────────────
TABLE_PATH = "./lakehouse_data/transactions"

def create_lakehouse():
    if os.path.exists("./lakehouse_data"):
        shutil.rmtree("./lakehouse_data", ignore_errors=True)

    print("Generating 1,000 rows of mock transaction data...")
    data = {
        "transaction_id": [str(uuid.uuid4()) for _ in range(1000)],
        "user_id":        np.random.randint(1000, 9999, 1000),
        "amount":         np.round(np.random.uniform(10.0, 5000.0, 1000), 2),
        "ssn":            [f"{random.randint(100,999)}-{random.randint(10,99)}-{random.randint(1000,9999)}" for _ in range(1000)],
        "region":         np.random.choice(["US", "EU", "APAC"], 1000),
    }
    df = pd.DataFrame(data)
    print(f"Writing Delta Lake table to {TABLE_PATH} ...")
    write_deltalake(TABLE_PATH, df)
    print("[OK] Lakehouse created successfully!\n")


# ─────────────────────────────────────────────────
# 4. FLASK WEB SERVER
# ─────────────────────────────────────────────────
app   = Flask(__name__)
sec   = SecurityManager()
USERS = [
    {"name": "Alice",   "role": "admin",            "avatar": "A", "color": "#7c3aed"},
    {"name": "Bob",     "role": "data_analyst",      "avatar": "B", "color": "#0891b2"},
    {"name": "Charlie", "role": "regional_analyst",  "avatar": "C", "color": "#059669"},
]

# ── Inline HTML (no separate static folder needed) ──────────────────
HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Secure Data Lakehouse</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&display=swap" rel="stylesheet"/>
<style>
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0a0e1a;--surface:#111827;--surface2:#1a2235;--border:#1f2d45;
  --primary:#6366f1;--primary-glow:rgba(99,102,241,.3);--accent:#06b6d4;
  --success:#10b981;--warning:#f59e0b;--danger:#ef4444;
  --text:#f1f5f9;--muted:#64748b;
}
html{scroll-behavior:smooth}
body{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}
body::before{content:'';position:fixed;inset:0;
  background-image:linear-gradient(rgba(99,102,241,.03) 1px,transparent 1px),linear-gradient(90deg,rgba(99,102,241,.03) 1px,transparent 1px);
  background-size:40px 40px;pointer-events:none;z-index:0}
.container{position:relative;z-index:1;max-width:1400px;margin:0 auto;padding:0 24px}

/* Header */
header{background:linear-gradient(135deg,rgba(17,24,39,.96),rgba(26,34,53,.96));
  border-bottom:1px solid var(--border);padding:20px 0;backdrop-filter:blur(20px);
  position:sticky;top:0;z-index:100}
.header-inner{display:flex;align-items:center;justify-content:space-between}
.logo{display:flex;align-items:center;gap:12px}
.logo-icon{width:44px;height:44px;background:linear-gradient(135deg,var(--primary),var(--accent));
  border-radius:12px;display:flex;align-items:center;justify-content:center;
  font-size:22px;box-shadow:0 0 20px var(--primary-glow)}
.logo-text h1{font-size:18px;font-weight:700}
.logo-text p{font-size:12px;color:var(--muted);margin-top:1px}
.status-badge{display:flex;align-items:center;gap:8px;background:rgba(16,185,129,.1);
  border:1px solid rgba(16,185,129,.3);border-radius:20px;padding:6px 14px;
  font-size:12px;font-weight:600;color:var(--success)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--success);animation:pulse 2s infinite}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}

/* Hero */
.hero{padding:60px 0 40px;text-align:center}
.hero-tag{display:inline-flex;align-items:center;gap:6px;background:rgba(99,102,241,.1);
  border:1px solid rgba(99,102,241,.3);border-radius:20px;padding:6px 16px;
  font-size:12px;font-weight:600;color:var(--primary);margin-bottom:20px}
.hero h2{font-size:clamp(28px,5vw,48px);font-weight:800;
  background:linear-gradient(135deg,#fff,var(--accent));
  -webkit-background-clip:text;-webkit-text-fill-color:transparent;
  line-height:1.2;margin-bottom:16px}
.hero p{font-size:16px;color:var(--muted);max-width:600px;margin:0 auto 40px}

/* Stats */
.stats-bar{display:flex;gap:16px;justify-content:center;flex-wrap:wrap;margin-bottom:50px}
.stat-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;
  padding:16px 24px;text-align:center;min-width:130px}
.stat-card .val{font-size:26px;font-weight:700;color:var(--primary)}
.stat-card .lbl{font-size:11px;color:var(--muted);margin-top:2px;text-transform:uppercase;letter-spacing:.5px}

/* Grid */
.main-grid{display:grid;grid-template-columns:320px 1fr;gap:24px;align-items:start}
@media(max-width:900px){.main-grid{grid-template-columns:1fr}}

/* Card */
.card{background:var(--surface);border:1px solid var(--border);border-radius:16px;overflow:hidden}
.card-header{padding:20px 24px;border-bottom:1px solid var(--border);display:flex;align-items:center;gap:10px}
.card-header h3{font-size:14px;font-weight:600}
.card-icon{width:32px;height:32px;background:var(--surface2);border-radius:8px;
  display:flex;align-items:center;justify-content:center;font-size:16px}
.card-body{padding:20px 24px}

/* Users */
.user-list{display:flex;flex-direction:column;gap:12px}
.user-card{display:flex;align-items:center;gap:14px;padding:14px 16px;border-radius:12px;
  border:2px solid transparent;cursor:pointer;transition:all .2s;background:var(--surface2)}
.user-card:hover{border-color:var(--primary);transform:translateX(4px)}
.user-card.active{border-color:var(--primary);background:rgba(99,102,241,.1)}
.avatar{width:44px;height:44px;border-radius:12px;display:flex;align-items:center;
  justify-content:center;font-size:18px;font-weight:700;color:#fff;flex-shrink:0}
.user-info h4{font-size:14px;font-weight:600}
.user-info span{font-size:11px;color:var(--muted);margin-top:2px;display:block}
.role-badge{margin-left:auto;padding:3px 8px;border-radius:6px;font-size:10px;font-weight:600;
  text-transform:uppercase;letter-spacing:.5px}

/* Policy */
.policy-section{margin-top:20px}
.policy-section h4{font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase;
  letter-spacing:.5px;margin-bottom:10px}
.policy-item{display:flex;align-items:flex-start;gap:8px;font-size:12px;
  padding:6px 0;border-bottom:1px solid var(--border)}
.policy-item:last-child{border:none}
.tag-g{background:rgba(16,185,129,.1);color:var(--success);border:1px solid rgba(16,185,129,.3);
  padding:2px 6px;border-radius:4px;font-size:11px}
.tag-r{background:rgba(239,68,68,.1);color:var(--danger);border:1px solid rgba(239,68,68,.3);
  padding:2px 6px;border-radius:4px;font-size:11px}
.tag-y{background:rgba(245,158,11,.1);color:var(--warning);border:1px solid rgba(245,158,11,.3);
  padding:2px 6px;border-radius:4px;font-size:11px}

/* Button */
.query-btn{width:100%;margin-top:20px;padding:14px;
  background:linear-gradient(135deg,var(--primary),var(--accent));
  border:none;border-radius:12px;color:#fff;font-size:14px;font-weight:600;
  cursor:pointer;transition:all .2s;display:flex;align-items:center;justify-content:center;gap:8px}
.query-btn:hover:not(:disabled){opacity:.9;transform:translateY(-1px);box-shadow:0 8px 24px var(--primary-glow)}
.query-btn:disabled{opacity:.5;cursor:not-allowed}

/* Banners */
.security-banner{border-radius:12px;padding:14px 18px;display:none;
  align-items:flex-start;gap:12px;font-size:13px}
.security-banner.active{display:flex;animation:fadeUp .3s ease}
.security-banner.cls{background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.3);color:#fca5a5}
.security-banner.rls{background:rgba(245,158,11,.1);border:1px solid rgba(245,158,11,.3);color:#fcd34d}
.banner-icon{font-size:18px;flex-shrink:0}

/* Table */
.results-area{display:flex;flex-direction:column;gap:20px}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{text-align:left;padding:10px 14px;background:var(--surface2);color:var(--muted);
  font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.5px;
  border-bottom:1px solid var(--border);white-space:nowrap}
tbody tr{border-bottom:1px solid var(--border);transition:background .15s}
tbody tr:hover{background:var(--surface2)}
tbody td{padding:10px 14px;max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row-count{font-size:12px;color:var(--muted);margin-left:auto}

/* Audit */
.audit-log{max-height:200px;overflow-y:auto;background:var(--bg);border-radius:10px;padding:12px}
.audit-entry{font-size:11px;font-family:'Courier New',monospace;color:var(--muted);
  padding:4px 0;border-bottom:1px solid var(--border);animation:fadeIn .3s forwards;opacity:0}
.audit-entry:last-child{border:none}
.audit-entry .ts{color:var(--primary)}
.audit-entry .ok{color:var(--success)}
.audit-entry .no{color:var(--danger)}

/* Misc */
.spinner{width:16px;height:16px;border:2px solid rgba(255,255,255,.3);
  border-top-color:#fff;border-radius:50%;animation:spin .6s linear infinite}
@keyframes spin{to{transform:rotate(360deg)}}
.empty-state{padding:60px 20px;text-align:center;color:var(--muted)}
.empty-state .icon{font-size:48px;margin-bottom:16px}
.empty-state p{font-size:14px}
@keyframes fadeUp{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:translateY(0)}}
@keyframes fadeIn{to{opacity:1}}
::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:var(--surface)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:4px}
</style>
</head>
<body>

<header>
  <div class="container">
    <div class="header-inner">
      <div class="logo">
        <div class="logo-icon">🏔️</div>
        <div class="logo-text">
          <h1>Secure Data Lakehouse</h1>
          <p>Fine-Grained Access Control · Delta Lake</p>
        </div>
      </div>
      <div class="status-badge"><div class="dot"></div>Live · Local Engine</div>
    </div>
  </div>
</header>

<div class="container">
  <div class="hero">
    <div class="hero-tag">🔐 Open Table Format · Apache Delta Lake Architecture</div>
    <h2>Policy-Based Data Access Control</h2>
    <p>Select a user below to simulate login and query the lakehouse. The security engine dynamically applies row-level and column-level filters in real time.</p>
    <div class="stats-bar">
      <div class="stat-card"><div class="val">1,000</div><div class="lbl">Total Rows</div></div>
      <div class="stat-card"><div class="val">3</div><div class="lbl">User Roles</div></div>
      <div class="stat-card"><div class="val">2</div><div class="lbl">Security Layers</div></div>
      <div class="stat-card"><div class="val" id="stat-q">0</div><div class="lbl">Queries Run</div></div>
    </div>
  </div>

  <div class="main-grid">
    <!-- LEFT -->
    <div>
      <div class="card">
        <div class="card-header"><div class="card-icon">👤</div><h3>Login as User</h3></div>
        <div class="card-body">
          <div class="user-list" id="user-list"></div>
          <div class="policy-section" id="policy-section" style="display:none">
            <h4>Active Policy Rules</h4>
            <div id="policy-items"></div>
          </div>
          <button class="query-btn" id="query-btn" disabled onclick="runQuery()">
            <span id="btn-text">Select a user to query</span>
          </button>
        </div>
      </div>

      <div class="card" style="margin-top:20px">
        <div class="card-header"><div class="card-icon">📋</div><h3>Audit Trail</h3></div>
        <div class="card-body" style="padding:12px 16px">
          <div class="audit-log" id="audit-log">
            <div class="audit-entry" style="opacity:.5">No queries logged yet...</div>
          </div>
        </div>
      </div>
    </div>

    <!-- RIGHT -->
    <div class="results-area">
      <div id="cls-banner" class="security-banner cls">
        <span class="banner-icon">🔒</span>
        <div><strong>Column-Level Security Active</strong>
          <div id="cls-detail" style="margin-top:4px;opacity:.8"></div></div>
      </div>
      <div id="rls-banner" class="security-banner rls">
        <span class="banner-icon">📍</span>
        <div><strong>Row-Level Security Active</strong>
          <div id="rls-detail" style="margin-top:4px;opacity:.8"></div></div>
      </div>
      <div class="card">
        <div class="card-header">
          <div class="card-icon">📊</div><h3>Query Results</h3>
          <span class="row-count" id="row-count"></span>
        </div>
        <div id="table-container">
          <div class="empty-state">
            <div class="icon">🗃️</div>
            <p>Select a user and click <strong>Query Lakehouse</strong> to see filtered results</p>
          </div>
        </div>
      </div>
    </div>
  </div>
  <br/><br/>
</div>

<script>
const ROLE_LABELS = {admin:'Admin',data_analyst:'Data Analyst',regional_analyst:'Regional Analyst'};
const ROLE_BADGE  = {admin:'Full',data_analyst:'Partial',regional_analyst:'US Only'};
const POLICIES = {
  admin:            {cls:null,rls:null},
  data_analyst:     {cls:['ssn'],rls:null},
  regional_analyst: {cls:['ssn'],rls:"region = 'US'"},
};
let selectedUser=null, queryCount=0;

async function init(){
  const users=await(await fetch('/api/users')).json();
  const list=document.getElementById('user-list');
  list.innerHTML='';
  users.forEach(u=>{
    const el=document.createElement('div');
    el.className='user-card'; el.id='u-'+u.name;
    el.onclick=()=>selectUser(u);
    el.innerHTML=`
      <div class="avatar" style="background:${u.color}">${u.avatar}</div>
      <div class="user-info"><h4>${u.name}</h4><span>${ROLE_LABELS[u.role]}</span></div>
      <div class="role-badge" style="background:${u.color}22;color:${u.color};border:1px solid ${u.color}44">
        ${ROLE_BADGE[u.role]}
      </div>`;
    list.appendChild(el);
  });
  refreshAudit();
}

function selectUser(u){
  selectedUser=u;
  document.querySelectorAll('.user-card').forEach(c=>c.classList.remove('active'));
  document.getElementById('u-'+u.name).classList.add('active');
  document.getElementById('query-btn').disabled=false;
  document.getElementById('btn-text').textContent='Query as '+u.name;
  const p=POLICIES[u.role];
  document.getElementById('policy-section').style.display='block';
  document.getElementById('policy-items').innerHTML=`
    <div class="policy-item"><span>📊</span> Table Access: <span class="tag-g">transactions ✓</span></div>
    <div class="policy-item"><span>🔒</span> Column Mask: ${p.cls?`<span class="tag-r">ssn hidden</span>`:`<span class="tag-g">all visible</span>`}</div>
    <div class="policy-item"><span>📍</span> Row Filter: ${p.rls?`<span class="tag-y">${p.rls}</span>`:`<span class="tag-g">no filter</span>`}</div>`;
}

async function runQuery(){
  if(!selectedUser)return;
  const btn=document.getElementById('query-btn');
  const txt=document.getElementById('btn-text');
  btn.disabled=true; txt.innerHTML='<div class="spinner"></div>';
  try{
    const r=await fetch('/api/query',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({user_name:selectedUser.name,user_role:selectedUser.role})});
    const data=await r.json();
    if(data.error){alert('Error: '+data.error);return;}
    // Banners
    const cb=document.getElementById('cls-banner');
    const rb=document.getElementById('rls-banner');
    if(data.hidden_columns?.length){
      cb.classList.add('active');
      document.getElementById('cls-detail').textContent=
        'Columns removed: '+data.hidden_columns.join(', ')+'. This data never left the security engine.';
    }else cb.classList.remove('active');
    if(data.row_filter){
      rb.classList.add('active');
      document.getElementById('rls-detail').textContent=
        'SQL predicate: '+data.row_filter+' — rows outside this filter are invisible to you.';
    }else rb.classList.remove('active');
    // Table
    let html='<div class="table-wrap"><table><thead><tr>';
    data.columns.forEach(c=>html+=`<th>${c.toUpperCase()}</th>`);
    html+='</tr></thead><tbody>';
    data.rows.forEach(row=>{
      html+='<tr>';
      data.columns.forEach(c=>{const v=row[c]??'';html+=`<td title="${v}">${v}</td>`;});
      html+='</tr>';
    });
    html+='</tbody></table></div>';
    document.getElementById('table-container').innerHTML=html;
    document.getElementById('row-count').textContent=
      `Showing ${Math.min(50,data.total)} of ${data.total} rows`;
    document.getElementById('stat-q').textContent=++queryCount;
    refreshAudit();
  }catch(e){console.error(e);}
  finally{btn.disabled=false;txt.textContent='Query as '+selectedUser.name;}
}

async function refreshAudit(){
  const entries=await(await fetch('/api/audit')).json();
  const log=document.getElementById('audit-log');
  if(!entries.length)return;
  log.innerHTML=entries.map((e,i)=>{
    const ok=e.includes('GRANTED'),no=e.includes('DENIED');
    const [ts,...rest]=e.split(' - ');
    return `<div class="audit-entry" style="animation-delay:${i*.05}s">
      <span class="ts">${ts}</span>
      <span class="${ok?'ok':no?'no':''}">${ok?'✅':no?'❌':'📝'} ${rest.slice(1).join(' - ')}</span>
    </div>`;
  }).join('');
}

init();
</script>
</body>
</html>"""

# ── Routes ───────────────────────────────────────
@app.route("/")
def index():
    return Response(HTML, mimetype="text/html")

@app.route("/api/users")
def api_users():
    return jsonify(USERS)

@app.route("/api/query", methods=["POST"])
def api_query():
    body      = request.get_json()
    user_name = body.get("user_name")
    user_role = body.get("user_role")
    user      = next((u for u in USERS if u["name"] == user_name), None)
    if not user:
        return jsonify({"error": "User not found"}), 404
    try:
        df = sec.read_secure_table(user_name, user_role, TABLE_PATH)
        return jsonify({
            "columns":        list(df.columns),
            "rows":           df.head(50).to_dict(orient="records"),
            "total":          len(df),
            "hidden_columns": sec.POLICIES[user_role]["hidden_columns"],
            "row_filter":     sec.POLICIES[user_role]["row_filter"],
        })
    except PermissionError as e:
        return jsonify({"error": str(e)}), 403
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/audit")
def api_audit():
    if not os.path.exists("audit.log"):
        return jsonify([])
    with open("audit.log") as f:
        lines = [l.strip() for l in f if l.strip()]
    return jsonify(list(reversed(lines[-20:])))


# ─────────────────────────────────────────────────
# 5. ENTRYPOINT
# ─────────────────────────────────────────────────
if __name__ == "__main__":
    create_lakehouse()            # create / refresh Delta Lake table
    import webbrowser, threading
    # Open browser after half-second so Flask starts first
    threading.Timer(0.8, lambda: webbrowser.open("http://127.0.0.1:5000")).start()
    print("[*] Starting Lakehouse UI -> http://127.0.0.1:5000")
    print("    Press Ctrl+C to stop.\n")
    app.run(port=5000, debug=False)
