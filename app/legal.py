"""Bilingual (English / Arabic) commercial Terms of Service & Privacy Policy pages.

Served publicly at ``GET /terms`` and ``GET /privacy`` with zero external CDN
dependencies and an instant LTR / RTL language toggle matching ``app/landing.py``.
"""

from __future__ import annotations

_SHARED_LEGAL_CSS = """
    :root {
      --bg: #0b1020;
      --surface: #121933;
      --border: #2a3668;
      --text: #eef2ff;
      --muted: #a5b4fc;
      --accent: #38bdf8;
    }
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Tahoma, sans-serif;
      background: radial-gradient(circle at top, #172554 0%, var(--bg) 55%);
      color: var(--text);
      line-height: 1.7;
      min-height: 100vh;
    }
    .wrap { max-width: 920px; margin: 0 auto; padding: 28px 20px 64px; }
    header {
      display: flex; justify-content: space-between; align-items: center;
      gap: 16px; padding-bottom: 22px; border-bottom: 1px solid var(--border);
      margin-bottom: 32px;
    }
    .brand { font-weight: 800; font-size: 1.2rem; color: var(--text); text-decoration: none; }
    .nav-actions { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .btn {
      display: inline-flex; align-items: center; justify-content: center;
      padding: 8px 14px; border-radius: 10px; font-weight: 600; font-size: 0.88rem;
      text-decoration: none; cursor: pointer; border: 1px solid var(--border);
      background: var(--surface); color: var(--text);
    }
    .btn-primary {
      background: linear-gradient(135deg, #0284c7, #2563eb);
      border-color: #38bdf8; color: #fff;
    }
    h1 { font-size: clamp(1.6rem, 3vw, 2.2rem); margin-bottom: 8px; }
    .updated { color: var(--muted); font-size: 0.88rem; margin-bottom: 26px; }
    .card {
      background: rgba(18, 25, 51, 0.9); border: 1px solid var(--border);
      border-radius: 16px; padding: 26px; margin-bottom: 18px;
    }
    .card h2 { font-size: 1.1rem; color: #f8fafc; margin-bottom: 10px; }
    .card p { color: #cbd5e1; font-size: 0.95rem; margin-bottom: 8px; }
    code {
      font-family: ui-monospace, monospace; font-size: 0.86rem;
      background: rgba(56, 189, 248, 0.12); color: #bae6fd;
      padding: 1px 6px; border-radius: 5px;
    }
    footer {
      margin-top: 36px; padding-top: 18px; border-top: 1px solid var(--border);
      display: flex; justify-content: space-between; flex-wrap: wrap; gap: 12px;
      font-size: 0.85rem; color: #94a3b8;
    }
    footer a { color: var(--accent); text-decoration: none; }
    [data-lang="ar"] { display: none; }
    html[lang="ar"] [data-lang="en"] { display: none; }
    html[lang="ar"] [data-lang="ar"] { display: revert; }
"""

_TOGGLE_SCRIPT = """
  <script>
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
  </script>
"""

TERMS_PAGE_HTML = f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RenewGate — Terms of Service</title>
  <style>{_SHARED_LEGAL_CSS}</style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="/">← RenewGate v1.0.0</a>
      <div class="nav-actions">
        <a class="btn" href="/privacy">
          <span data-lang="en">Privacy Policy</span>
          <span data-lang="ar">سياسة الخصوصية</span>
        </a>
        <button class="btn btn-primary" id="langToggle" type="button" onclick="toggleLang()">العربية</button>
      </div>
    </header>

    <h1>
      <span data-lang="en">Commercial Terms of Service</span>
      <span data-lang="ar">شروط الخدمة والاشتراك التجاري</span>
    </h1>
    <p class="updated">
      <span data-lang="en">Effective Date: December 2026 · Operator: Abdulla S S Jalhoum (trading as RenewGate)</span>
      <span data-lang="ar">تاريخ السريان: ديسمبر 2026 · المشغّل ومالك الحقوق: Abdulla S S Jalhoum (RenewGate)</span>
    </p>

    <div class="card">
      <h2>
        <span data-lang="en">1. Service Scope &amp; Deterministic Execution</span>
        <span data-lang="ar">1. نطاق الخدمة والتنفيذ الحتمي</span>
      </h2>
      <p>
        <span data-lang="en">
          RenewGate provides a deterministic, rule-based subscription renewal refund eligibility,
          audit ledger, and optional Stripe refund execution API ("Service") for B2B software businesses
          ("Customer"). RenewGate makes zero generative AI decisions on refund execution and acts strictly
          upon server-fetched Stripe records, Customer's usage telemetry, and Customer's active policy configuration.
        </span>
        <span data-lang="ar">
          تقدّم منصة RenewGate محركاً حتمياً قائماً على القواعد لفحص أهلية استرداد تجديدات الاشتراكات،
          وتوثيقها في دفتر تدقيق مشفر، وتنفيذها اختيارياً عبر Stripe لصالح شركات البرمجيات ("العميل").
          لا تستخدم المنصة أي قرارات تخمينية من نماذج الذكاء الاصطناعي في تحريك الأموال، بل تعمل حصراً
          وفق بيانات Stripe وتليمتري الاستخدام وسياسة العميل المفعّلة.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">2. Customer Policy &amp; Shadow-Mode Graduation Responsibility</span>
        <span data-lang="ar">2. مسؤولية العميل عن ضبط السياسة ومرحلة التجربة (Shadow Mode)</span>
      </h2>
      <p>
        <span data-lang="en">
          Customer is solely responsible for selecting and reviewing its refund policy thresholds
          (including <code>renewal_window_hours</code>, <code>max_auto_refund_cents</code>, allowed currencies,
          and usage limits), streaming accurate product usage telemetry, and validating decisions in
          <code>CSV Backtest</code> and <code>shadow</code> mode prior to requesting activation of <code>live</code>
          refund execution. Refunds executed by Stripe in accordance with Customer's active policy and
          telemetry signals are final and authorized by Customer.
        </span>
        <span data-lang="ar">
          يتحمل العميل وحده مسؤولية اختيار ومراجعة حدود سياسة الاسترداد الخاصة به (بما في ذلك النافذة الزمنية،
          وسقف المبالغ، وحدود الاستخدام)، وإرسال بيانات استخدام دقيقة، والتحقق من جودة القرارات في وضعي
          <code>CSV Backtest</code> و <code>shadow</code> قبل طلب الترقية إلى وضع التنفيذ الحي <code>live</code>.
          تُعد عمليات الاسترداد المنفذة وفق سياسة العميل المفعّلة مصرحاً بها رسمياً من العميل.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">3. Credentials, Least Privilege &amp; Acceptable Use</span>
        <span data-lang="ar">3. مفاتيح الربط وأقل الصلاحيات والاستخدام المقبول</span>
      </h2>
      <p>
        <span data-lang="en">
          Customer agrees to provision least-privilege Stripe Restricted API Keys (read access to billing
          context and write access limited to refunds), keep issued <code>rg_live_*</code> RBAC API keys
          confidential, and immediately revoke any compromised key via <code>DELETE /v1/admin/keys/{{key_id}}</code>.
          Customer shall not reverse-engineer, resell, or sub-host the Service without written authorization.
        </span>
        <span data-lang="ar">
          يلتزم العميل بتزويد مفاتيح Stripe مقيدة الصلاحيات (Restricted Keys للقراءة وتنفيذ الاسترداد فقط)،
          والحفاظ على سرية مفاتيح <code>rg_live_*</code> الصادرة له وإلغاء أي مفتاح مخترق فوراً، كما يُحظر
          عكس هندسة النظام أو إعادة بيعه دون ترخيص خطي مسبق.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">4. Intellectual Property Ownership</span>
        <span data-lang="ar">4. حقوق الملكية الفكرية</span>
      </h2>
      <p>
        <span data-lang="en">
          All intellectual property rights in the RenewGate software, deterministic evaluation engine,
          dual hash-chain ledger architecture, MCP server, and documentation belong exclusively to
          <strong>Abdulla S S Jalhoum (RenewGate)</strong>. Customer retains 100% ownership of its tenant
          data, ticket records, and signed compliance audit bundles.
        </span>
        <span data-lang="ar">
          تعود جميع حقوق الملكية الفكرية لبرمجيات RenewGate ومحرك القواعد وبنية سلسلتي التجزئة وخادم MCP
          حصرياً للمالك <strong>Abdulla S S Jalhoum (RenewGate)</strong>، بينما يحتفظ العميل بملكية كاملة
          (100%) لبياناته وتذاكره وحزم التدقيق الموقعة الخاصة به.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">5. Limitation of Liability &amp; Third-Party Disclaimers</span>
        <span data-lang="ar">5. سقف المسؤولية المالية وإخلاء مسؤولية الأطراف الثالثة</span>
      </h2>
      <p>
        <span data-lang="en">
          THE SERVICE IS PROVIDED "AS IS" WITHOUT WARRANTIES OF UNINTERRUPTED THIRD-PARTY AVAILABILITY.
          RenewGate is not responsible for outages or errors originating from Stripe, Slack, Zendesk,
          Intercom, or Customer's own infrastructure. TO THE MAXIMUM EXTENT PERMITTED BY APPLICABLE LAW,
          IN NO EVENT SHALL RENEWGATE OR ITS OPERATOR BE LIABLE FOR INDIRECT, CONSEQUENTIAL, OR INCIDENTAL
          DAMAGES, OR FOR ANY REFUND SUMS ISSUED PURSUANT TO CUSTOMER'S ACTIVE POLICY. RENEWGATE'S TOTAL
          CUMULATIVE LIABILITY FOR ALL CLAIMS SHALL NOT EXCEED THE SUBSCRIPTION FEES ACTUALLY PAID BY
          CUSTOMER TO RENEWGATE DURING THE THREE (3) MONTHS IMMEDIATELY PRECEDING THE EVENT GIVING RISE TO LIABILITY.
        </span>
        <span data-lang="ar">
          تُقدَّم الخدمة "كما هي" دون ضمان عدم انقطاع خدمات الأطراف الخارجية (مثل Stripe أو Slack أو Zendesk).
          وإلى أقصى حد يسمح به القانون، لا يتحمل مشغّل RenewGate أي مسؤولية عن الأضرار غير المباشرة أو التبعية
          أو عن مبالغ الاستردادات المنفذة بموجب سياسة العميل المفعّلة، وفي جميع الأحوال لا يتجاوز إجمالي سقف
          المسؤولية التراكمية مجموع رسوم الاشتراك التي دفعها العميل فعلياً لـ RenewGate خلال الأشهر الثلاثة (3)
          السابقة مباشرةً لسبب المطالبة.
        </span>
      </p>
    </div>

    <footer>
      <span>Copyright © 2026 Abdulla S S Jalhoum (RenewGate). All Rights Reserved.</span>
      <span><a href="/">Home</a> · <a href="/privacy">Privacy Policy</a> · <a href="/docs">API Docs</a></span>
    </footer>
  </div>
  {_TOGGLE_SCRIPT}
</body>
</html>
"""

PRIVACY_PAGE_HTML = f"""<!DOCTYPE html>
<html lang="en" dir="ltr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>RenewGate — Privacy Policy &amp; Data Protection</title>
  <style>{_SHARED_LEGAL_CSS}</style>
</head>
<body>
  <div class="wrap">
    <header>
      <a class="brand" href="/">← RenewGate v1.0.0</a>
      <div class="nav-actions">
        <a class="btn" href="/terms">
          <span data-lang="en">Terms of Service</span>
          <span data-lang="ar">شروط الخدمة</span>
        </a>
        <button class="btn btn-primary" id="langToggle" type="button" onclick="toggleLang()">العربية</button>
      </div>
    </header>

    <h1>
      <span data-lang="en">Privacy Policy &amp; Data Processing Summary</span>
      <span data-lang="ar">سياسة الخصوصية وملخص معالجة البيانات</span>
    </h1>
    <p class="updated">
      <span data-lang="en">Effective Date: December 2026 · Built on Zero-PII Audit Ledger Principles</span>
      <span data-lang="ar">تاريخ السريان: ديسمبر 2026 · مصمم بمبدأ عدم تخزين البيانات الشخصية في سجل التدقيق</span>
    </p>

    <div class="card">
      <h2>
        <span data-lang="en">1. Data Minimization &amp; Zero-PII Audit Ledger</span>
        <span data-lang="ar">1. تقليل البيانات وسجل التدقيق الخالي من البيانات الشخصية (Zero-PII)</span>
      </h2>
      <p>
        <span data-lang="en">
          RenewGate is engineered to verify refund eligibility with minimal personal data exposure.
          We <strong>never</strong> store payment card numbers, bank account details, end-customer names,
          or end-customer email addresses in our immutable <code>audit_ledger</code> or <code>reconciliations</code>
          tables. When requester email verification (<code>REQUESTER_NOT_VERIFIED</code>) runs, comparison against
          Stripe's invoice record occurs strictly in memory and only the non-PII match status
          (<code>customer_id</code>, <code>email</code>, <code>mismatch</code>, or <code>not_provided</code>) is recorded.
        </span>
        <span data-lang="ar">
          صُممت منصة RenewGate للتحقق من أهلية الاسترداد بأقل قدر ممكن من البيانات؛ فنحن <strong>لا نخزّن أبداً</strong>
          أرقام البطاقات البنكية أو الحسابات أو أسماء المشتركين أو عناوين بريدهم الإلكتروني داخل جداول
          <code>audit_ledger</code> أو <code>reconciliations</code>. تتم مطابقة بريد صاحب التذكرة مع فاتورة Stripe
          لحظياً في الذاكرة فقط، ولا يُحفظ في السجل سوى رمز النتيجة دون البريد الإلكتروني نفسه.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">2. Cryptographic Protection &amp; Tenant Isolation</span>
        <span data-lang="ar">2. التشفير وعزل بيانات الشركات (Multi-Tenant Isolation)</span>
      </h2>
      <p>
        <span data-lang="en">
          Every tenant's integration secrets (Stripe API key, Stripe webhook signing secret, and Slack/HTTPS
          escalation webhook URL) are encrypted at rest using authenticated <strong>AES-256-GCM</strong> envelope
          encryption derived via HKDF-SHA256 and cryptographically bound to the owning <code>tenant_id</code> via
          AEAD Associated Authenticated Data (<code>AAD</code>). Tenant RBAC API keys are stored exclusively as
          one-way <code>SHA-256</code> hashes.
        </span>
        <span data-lang="ar">
          تُشفَّر جميع أسرار الربط الخاصة بكل شركة (مفتاح Stripe، سر الـ Webhook، ورابط تنبيهات Slack) على القرص
          بتشفير <strong>AES-256-GCM</strong> الموثق والمرتبط بمعرّف الشركة <code>tenant_id</code> لمنع أي فك تشفير
          عابر للمستأجرين، كما تُخزن مفاتيح الدخول كبصمات <code>SHA-256</code> أحادية الاتجاه فقط.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">3. GDPR / UK GDPR Roles &amp; Zero AI Model Training</span>
        <span data-lang="ar">3. الامتثال لـ GDPR وعدم استخدام البيانات لتدريب الذكاء الاصطناعي</span>
      </h2>
      <p>
        <span data-lang="en">
          For opaque billing references (<code>cus_*</code>, <code>in_*</code>, <code>ch_*</code>) and ticket IDs
          processed through the Service, Customer acts as the <strong>Data Controller</strong> and RenewGate acts
          solely as a <strong>Data Processor</strong> under Customer's instructions. RenewGate never sells tenant
          or customer data and never uses processed records to train artificial intelligence or machine-learning models.
        </span>
        <span data-lang="ar">
          فيما يخص المعرّفات المرجعية للفواتير والتذاكر، يتصرف العميل بصفته <strong>المتحكم بالبيانات (Data Controller)</strong>
          وتعمل RenewGate حصراً كـ <strong>معالج بيانات (Data Processor)</strong> وفق تعليماته. لا نبيع أي بيانات
          إطلاقاً ولا نستخدم سجلات العملاء لتدريب أي نماذج ذكاء اصطناعي.
        </span>
      </p>
    </div>

    <div class="card">
      <h2>
        <span data-lang="en">4. Compliance Export &amp; Offboarding Deletion</span>
        <span data-lang="ar">4. تصدير سجلات الامتثال وحذف البيانات عند إنهاء الاشتراك</span>
      </h2>
      <p>
        <span data-lang="en">
          Customers may export HMAC-SHA256 signed audit bundles at any time via <code>GET /v1/audit/export</code>.
          Upon written request at subscription termination, RenewGate revokes all tenant API keys, purges encrypted
          integration credentials immediately, and deletes tenant records within 30 days unless retention is
          required by applicable law.
        </span>
        <span data-lang="ar">
          يمكن للعميل في أي وقت تصدير حزمة التدقيق الموقعة عبر <code>GET /v1/audit/export</code>. وعند إنهاء الاشتراك
          وبناءً على طلب العميل، يتم إبطال جميع المفاتيح ومسح أسرار الربط المشفرة فوراً وحذف بيانات المستأجر خلال 30 يوماً.
        </span>
      </p>
    </div>

    <footer>
      <span>Copyright © 2026 Abdulla S S Jalhoum (RenewGate). All Rights Reserved.</span>
      <span><a href="/">Home</a> · <a href="/terms">Terms of Service</a> · <a href="/docs">API Docs</a></span>
    </footer>
  </div>
  {_TOGGLE_SCRIPT}
</body>
</html>
"""
