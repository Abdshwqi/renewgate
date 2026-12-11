"""Commercial product landing page & interactive ROI calculator served at ``GET /``.

Self-contained HTML5 + CSS + vanilla JS with zero external CDN dependencies
and an instant English / Arabic (LTR / RTL) toggle.
"""

from __future__ import annotations

LANDING_PAGE_HTML = """<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RenewGate v1.0 — Deterministic Stripe Renewal Refund Guardrail</title>
  <style>
    :root {
      --bg: #0b1020;
      --surface: #121933;
      --surface-2: #192246;
      --border: #2a3668;
      --text: #eef2ff;
      --muted: #a5b4fc;
      --accent: #38bdf8;
      --accent-2: #34d399;
      --warn: #fbbf24;
      --danger: #f87171;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Tahoma, sans-serif;
      background: radial-gradient(circle at top, #172554 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.6;
      min-height: 100vh;
    }
    .wrap { max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }
    header {
      display: flex; justify-content: space-between; align-items: center;
      gap: 16px; padding-bottom: 24px; border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 10px; font-weight: 800; font-size: 1.25rem; }
    .badge {
      font-size: 0.75rem; font-weight: 700; padding: 3px 10px; border-radius: 999px;
      background: rgba(56, 189, 248, 0.16); color: var(--accent); border: 1px solid rgba(56, 189, 248, 0.4);
    }
    .nav-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .btn {
      display: inline-flex; align-items: center; justify-content: center; gap: 6px;
      padding: 9px 16px; border-radius: 10px; font-weight: 600; font-size: 0.9rem;
      text-decoration: none; cursor: pointer; border: 1px solid var(--border);
      background: var(--surface); color: var(--text); transition: transform 0.12s, border-color 0.12s;
    }
    .btn:hover { border-color: var(--accent); transform: translateY(-1px); }
    .btn-primary {
      background: linear-gradient(135deg, #0284c7, #2563eb);
      border-color: #38bdf8; color: #fff;
    }
    .hero { padding: 52px 0 36px; display: grid; gap: 22px; max-width: 860px; }
    .hero h1 { font-size: clamp(1.9rem, 3.8vw, 2.95rem); line-height: 1.18; letter-spacing: -0.02em; }
    .hero p { color: #cbd5e1; font-size: 1.08rem; }
    .hero-cta { display: flex; gap: 12px; flex-wrap: wrap; padding-top: 6px; }
    .grid-3 {
      display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 18px; margin: 28px 0 40px;
    }
    .card {
      background: rgba(18, 25, 51, 0.88); border: 1px solid var(--border);
      border-radius: 16px; padding: 22px;
    }
    .card h3 { font-size: 1.06rem; margin-bottom: 8px; color: #f8fafc; }
    .card p { font-size: 0.93rem; color: #cbd5e1; }
    .pill {
      display: inline-block; font-size: 0.74rem; font-weight: 700; padding: 2px 9px;
      border-radius: 6px; margin-bottom: 10px; font-family: ui-monospace, monospace;
    }
    .pill-ok { background: rgba(52, 211, 153, 0.15); color: var(--accent-2); }
    .pill-deny { background: rgba(248, 113, 113, 0.15); color: var(--danger); }
    .pill-esc { background: rgba(251, 191, 36, 0.15); color: var(--warn); }
    .roi-box {
      background: linear-gradient(160deg, var(--surface), var(--surface-2));
      border: 1px solid var(--border); border-radius: 18px; padding: 28px;
      display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 28px;
      margin-bottom: 40px;
    }
    .field { margin-bottom: 16px; }
    .field label {
      display: flex; justify-content: space-between; font-size: 0.9rem;
      color: #e2e8f0; margin-bottom: 6px; font-weight: 600;
    }
    .field input[type="range"] { width: 100%; accent-color: var(--accent); cursor: pointer; }
    .roi-results {
      display: grid; grid-template-columns: repeat(2, 1fr); gap: 14px; align-content: center;
    }
    .metric {
      background: rgba(11, 16, 32, 0.65); border: 1px solid var(--border);
      border-radius: 12px; padding: 16px;
    }
    .metric .k { font-size: 0.8rem; color: var(--muted); margin-bottom: 4px; }
    .metric .v { font-size: 1.5rem; font-weight: 800; color: #fff; }
    .metric.highlight { border-color: var(--accent-2); grid-column: span 2; }
    .metric.highlight .v { color: var(--accent-2); font-size: 1.85rem; }
    pre {
      background: #070b17; border: 1px solid var(--border); border-radius: 12px;
      padding: 16px; overflow-x: auto; font-size: 0.83rem; color: #bae6fd; direction: ltr; text-align: left;
    }
    footer {
      margin-top: 44px; padding-top: 20px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px;
      font-size: 0.86rem; color: #94a3b8;
    }
    [data-lang="ar"] { display: none; }
    html[lang="ar"] [data-lang="en"] { display: none; }
    html[lang="ar"] [data-lang="ar"] { display: revert; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="brand">
        <span>RenewGate</span>
        <span class="badge">v1.0.0 · Fail-Closed SaaS</span>
      </div>
      <div class="nav-actions">
        <a class="btn" href="/docs">
          <span data-lang="en">OpenAPI Docs</span>
          <span data-lang="ar">توثيق الـ API</span>
        </a>
        <a class="btn" href="/healthz">
          <span data-lang="en">Gateway Health</span>
          <span data-lang="ar">حالة البوابة</span>
        </a>
        <button class="btn btn-primary" id="langToggle" type="button" onclick="toggleLang()">العربية</button>
      </div>
    </header>

    <section class="hero">
      <h1>
        <span data-lang="en">Deterministic Stripe Renewal Refund Execution &amp; AI Agent Guardrail.</span>
        <span data-lang="ar">حارس الاسترداد الحتمي لتجديدات Stripe ووكلاء الدعم بالذكاء الاصطناعي.</span>
      </h1>
      <p>
        <span data-lang="en">
          Zero LLM hallucinations on money-moving decisions. RenewGate cross-checks Stripe renewal invoices,
          post-renewal product usage telemetry, 12-month refund history, and open disputes in milliseconds —
          recording every decision and reconciliation in a per-tenant hash-chained audit ledger.
        </span>
        <span data-lang="ar">
          صفر هلوسة من نماذج الذكاء الاصطناعي في القرارات المالية. يفحص RenewGate فواتير التجديد الحقيقية من Stripe،
          واستخدام العميل للمنتج بعد التجديد، وسجل الاستردادات والنزاعات المفتوحة خلال أجزاء من الثانية — مع توثيق
          كل قرار وتسوية في دفتر تدقيق مشفر بسلسلة تجزئة مستقلة لكل شركة.
        </span>
      </p>
      <div class="hero-cta">
        <a class="btn btn-primary" href="/docs">
          <span data-lang="en">Explore /v1/evaluate/stripe</span>
          <span data-lang="ar">استكشف واجهة /v1/evaluate/stripe</span>
        </a>
        <a class="btn" href="#roi">
          <span data-lang="en">Calculate Your Annual ROI</span>
          <span data-lang="ar">احسب عائد الاستثمار السنوي</span>
        </a>
      </div>
    </section>

    <section class="grid-3">
      <div class="card">
        <span class="pill pill-ok">AUTO_APPROVE</span>
        <h3>
          <span data-lang="en">Instant Verified Refunds</span>
          <span data-lang="ar">استرداد فوري موثّق</span>
        </h3>
        <p>
          <span data-lang="en">Executes idempotent Stripe refunds only when billing_reason is subscription_cycle, usage is within limits, and zero disputes exist.</span>
          <span data-lang="ar">ينفذ الاسترداد التلقائي على Stripe فقط لفواتير التجديد الفعلية ضمن النافذة الزمنية وحدود الاستخدام وبدون أي نزاعات مفتوحة.</span>
        </p>
      </div>
      <div class="card">
        <span class="pill pill-deny">AUTO_DENY</span>
        <h3>
          <span data-lang="en">Stop Revenue Leakage</span>
          <span data-lang="ar">إيقاف تسرب الإيرادات</span>
        </h3>
        <p>
          <span data-lang="en">Automatically declines expired renewal windows, duplicate cycle refunds, or heavy post-renewal usage with ready Zendesk/Intercom replies.</span>
          <span data-lang="ar">يرفض تلقائياً الطلبات خارج نافذة التجديد أو المكررة أو ذات الاستخدام الفعلي العالي مع قوالب رد جاهزة لـ Zendesk وIntercom.</span>
        </p>
      </div>
      <div class="card">
        <span class="pill pill-esc">ESCALATE_TO_HUMAN</span>
        <h3>
          <span data-lang="en">Fail-Closed + Slack Alerts</span>
          <span data-lang="ar">تصعيد آمن وتنبيهات Slack فورية</span>
        </h3>
        <p>
          <span data-lang="en">Missing telemetry, open disputes, high amounts, or non-renewal invoices escalate immediately to Slack / signed webhooks.</span>
          <span data-lang="ar">عند غياب بيانات الاستخدام أو وجود نزاع أو مبالغ كبيرة، يُصعَّد القرار فوراً لفريق الدعم عبر Slack أو Webhook موقع.</span>
        </p>
      </div>
    </section>

    <section id="roi" class="roi-box">
      <div>
        <h2 style="margin-bottom: 14px;">
          <span data-lang="en">Interactive Annual ROI Calculator</span>
          <span data-lang="ar">حاسبة التوفير والعائد السنوي (ROI)</span>
        </h2>
        <div class="field">
          <label for="ticketsInput">
            <span><span data-lang="en">Monthly renewal refund tickets</span><span data-lang="ar">تذاكر استرداد التجديد شهرياً</span></span>
            <strong id="ticketsVal">400</strong>
          </label>
          <input id="ticketsInput" type="range" min="50" max="5000" step="50" value="400" oninput="calcROI()" />
        </div>
        <div class="field">
          <label for="minsInput">
            <span><span data-lang="en">Manual review minutes / ticket</span><span data-lang="ar">دقائق المراجعة اليدوية للتذكرة</span></span>
            <strong id="minsVal">5 min</strong>
          </label>
          <input id="minsInput" type="range" min="2" max="20" step="1" value="5" oninput="calcROI()" />
        </div>
        <div class="field">
          <label for="costInput">
            <span><span data-lang="en">Support agent cost (USD / hour)</span><span data-lang="ar">تكلفة ساعة موظف الدعم (USD)</span></span>
            <strong id="costVal">$32/h</strong>
          </label>
          <input id="costInput" type="range" min="15" max="90" step="1" value="32" oninput="calcROI()" />
        </div>
        <div class="field">
          <label for="invoiceInput">
            <span><span data-lang="en">Average renewal invoice (USD)</span><span data-lang="ar">متوسط قيمة فاتورة التجديد (USD)</span></span>
            <strong id="invoiceVal">$39</strong>
          </label>
          <input id="invoiceInput" type="range" min="10" max="300" step="1" value="39" oninput="calcROI()" />
        </div>
      </div>

      <div class="roi-results">
        <div class="metric">
          <div class="k"><span data-lang="en">Automated Decisions (82%)</span><span data-lang="ar">تذاكر مؤتمتة شهرياً (82%)</span></div>
          <div class="v" id="autoTicketsOut">328 / mo</div>
        </div>
        <div class="metric">
          <div class="k"><span data-lang="en">Support Hours Saved / Yr</span><span data-lang="ar">ساعات دعم موفرة سنوياً</span></div>
          <div class="v" id="hoursSavedOut">328 h</div>
        </div>
        <div class="metric">
          <div class="k"><span data-lang="en">Labor Cost Saved / Yr</span><span data-lang="ar">وفر تكلفة فريق الدعم سنوياً</span></div>
          <div class="v" id="laborSavedOut">$10,496</div>
        </div>
        <div class="metric">
          <div class="k"><span data-lang="en">Prevented Refund Leakage (7%)</span><span data-lang="ar">إيرادات محفوظة من الاسترداد الخاطئ (7%)</span></div>
          <div class="v" id="leakageSavedOut">$13,104</div>
        </div>
        <div class="metric highlight">
          <div class="k"><span data-lang="en">Estimated Annual Net Value</span><span data-lang="ar">إجمالي القيمة السنوية المقدّرة</span></div>
          <div class="v" id="totalValueOut">$23,600 / yr</div>
        </div>
      </div>
    </section>

    <section class="card">
      <h3 style="margin-bottom: 10px;">
        <span data-lang="en">Graduate Safely: CSV Backtest → Shadow Mode → Live Stripe + MCP</span>
        <span data-lang="ar">اعتماد تدريجي آمن: اختبار CSV التاريخي ← وضع Shadow ← التنفيذ الحي وربط MCP</span>
      </h3>
      <pre>curl -X POST https://your-renewgate-host/v1/evaluate/stripe \\
  -H "X-API-Key: rg_live_acme_evaluator_key" \\
  -H "Content-Type: application/json" \\
  -d '{"ticket_id": "zd_48291", "stripe_invoice_id": "in_1UlCt2CLre8qdQX4", "requester_email": "customer@example.com"}'</pre>
    </section>

    <footer>
      <span>© 2026 Abdulla S S Jalhoum (RenewGate v1.0.0) · AES-256-GCM Multi-Tenant Guardrail</span>
      <span>
        <a href="/terms" style="color: var(--accent); text-decoration: none;">Terms of Service</a> ·
        <a href="/privacy" style="color: var(--accent); text-decoration: none;">Privacy Policy</a> ·
        <a href="/docs" style="color: var(--accent); text-decoration: none;">API Docs</a>
      </span>
    </footer>
  </div>

  <script>
    function fmtUSD(n) {
      return "$" + Math.round(n).toLocaleString("en-US");
    }
    function calcROI() {
      var tickets = Number(document.getElementById("ticketsInput").value);
      var mins = Number(document.getElementById("minsInput").value);
      var hourly = Number(document.getElementById("costInput").value);
      var invoice = Number(document.getElementById("invoiceInput").value);

      var autoTickets = Math.round(tickets * 0.82);
      var hoursYear = (autoTickets * 12 * mins) / 60;
      var laborYear = hoursYear * hourly;
      var leakageYear = tickets * 12 * 0.07 * invoice;

      document.getElementById("ticketsVal").textContent = tickets;
      document.getElementById("minsVal").textContent = mins + " min";
      document.getElementById("costVal").textContent = "$" + hourly + "/h";
      document.getElementById("invoiceVal").textContent = "$" + invoice;

      document.getElementById("autoTicketsOut").textContent = autoTickets.toLocaleString("en-US") + " / mo";
      document.getElementById("hoursSavedOut").textContent = Math.round(hoursYear).toLocaleString("en-US") + " h";
      document.getElementById("laborSavedOut").textContent = fmtUSD(laborYear);
      document.getElementById("leakageSavedOut").textContent = fmtUSD(leakageYear);
      document.getElementById("totalValueOut").textContent = fmtUSD(laborYear + leakageYear) + " / yr";
    }
    function toggleLang() {
      var html = document.documentElement;
      var btn = document.getElementById("langToggle");
      if (html.lang === "en") {
        html.lang = "ar";
        html.dir = "rtl";
        btn.textContent = "English";
      } else {
        html.lang = "en";
        html.dir = "ltr";
        btn.textContent = "العربية";
      }
    }
    calcROI();
  </script>
</body>
</html>
"""
