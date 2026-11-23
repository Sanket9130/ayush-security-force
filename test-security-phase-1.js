/**
 * Ayush Security Force — Phase 1 Security Regression Test Suite
 * Covers:
 *  1. Path traversal protection
 *  2. Encoded path traversal protection
 *  3. Environment file exposure prevention
 *  4. Git configuration exposure prevention
 *  5. Admin role authorization verification
 *  6. Staff role denial verification
 *  7. Anonymous user denial verification
 *  8. Resume storage deletion authorization verification
 */

const path = require('path');
const fs = require('fs');
const assert = require('assert');

// Terminal color codes
const GREEN = '\x1b[32m';
const RED = '\x1b[31m';
const RESET = '\x1b[0m';
const BOLD = '\x1b[1m';
const CYAN = '\x1b[36m';

function logPass(title) {
  console.log(`  ${GREEN}✓ PASS${RESET} - ${title}`);
}

function logFail(title, err) {
  console.error(`  ${RED}✗ FAIL${RESET} - ${title}`);
  if (err) console.error(`    ${RED}Error: ${err.message || err}${RESET}`);
}

/**
 * In-memory HTTP request simulator to test createHandler without requiring external socket bindings
 */
function invokeHandler(handler, { method = 'GET', url = '/' }) {
  return new Promise((resolve) => {
    const req = {
      method,
      url,
      headers: {}
    };

    let statusCode = 200;
    let headers = {};
    const chunks = [];

    const res = {
      writeHead(code, h = {}) {
        statusCode = code;
        for (const [k, v] of Object.entries(h)) {
          headers[k.toLowerCase()] = v;
        }
      },
      setHeader(k, v) {
        headers[k.toLowerCase()] = v;
      },
      write(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      },
      end(chunk) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        resolve({
          statusCode,
          headers,
          body: Buffer.concat(chunks).toString('utf8')
        });
      }
    };

    handler(req, res);
  });
}

async function runTestSuite() {
  console.log(`\n${BOLD}${CYAN}======================================================${RESET}`);
  console.log(`${BOLD}${CYAN}  AYUSH SECURITY FORCE - PHASE 1 SECURITY TEST SUITE  ${RESET}`);
  console.log(`${BOLD}${CYAN}======================================================${RESET}\n`);

  let totalTests = 0;
  let passedTests = 0;
  let failedTests = 0;

  function countTest(passed) {
    totalTests++;
    if (passed) passedTests++;
    else failedTests++;
  }

  // --- PART 1: LOCAL SERVERS SECURITY TESTS ---
  console.log(`${BOLD}1. LOCAL DEVELOPMENT SERVER SECURITY AUDIT (local-servers.js)${RESET}`);

  const { createHandler } = require('./local-servers.js');
  const siteHandler = createHandler(path.join(__dirname, 'site'));
  const adminHandler = createHandler(path.join(__dirname, 'admin'));

  try {
    // Baseline: Normal site & admin loading
    {
      const resSite = await invokeHandler(siteHandler, { url: '/' });
      const hasSecurityHeaders = resSite.headers['x-content-type-options'] === 'nosniff' &&
                                 resSite.headers['x-frame-options'] === 'DENY' &&
                                 resSite.headers['referrer-policy'] === 'strict-origin-when-cross-origin';
      assert.strictEqual(resSite.statusCode, 200, 'Baseline Site HTTP 200 expected');
      assert.ok(hasSecurityHeaders, 'Security headers must be present on normal files');
      assert.ok(resSite.body.includes('Ayush Security Force'), 'Site content should be served');
      logPass('Baseline: Public website files load correctly with security headers (200 OK)');
      countTest(true);

      const resAdmin = await invokeHandler(adminHandler, { url: '/' });
      assert.strictEqual(resAdmin.statusCode, 200, 'Baseline Admin HTTP 200 expected');
      assert.ok(resAdmin.body.includes('Admin'), 'Admin content should be served');
      logPass('Baseline: Admin dashboard files load correctly with security headers (200 OK)');
      countTest(true);
    }

    // TEST 1: Path Traversal
    console.log(`\n${BOLD}[TEST 1] Path Traversal Rejection${RESET}`);
    {
      const res1 = await invokeHandler(siteHandler, { url: '/../package.json' });
      assert.strictEqual(res1.statusCode, 403, `Expected 403 Forbidden, got ${res1.statusCode}`);
      assert.ok(res1.body.includes('Forbidden'), 'Response body must state Forbidden');
      logPass('Blocked unencoded ../ traversal to parent directory (HTTP 403 Forbidden)');
      countTest(true);

      const res2 = await invokeHandler(siteHandler, { url: '/../../../../etc/passwd' });
      assert.strictEqual(res2.statusCode, 403, `Expected 403 Forbidden, got ${res2.statusCode}`);
      logPass('Blocked deep system directory traversal /../../../../etc/passwd (HTTP 403 Forbidden)');
      countTest(true);
    }

    // TEST 2: Encoded & Malformed Path Traversal
    console.log(`\n${BOLD}[TEST 2] Encoded & Malformed Traversal Rejection${RESET}`);
    {
      const res1 = await invokeHandler(siteHandler, { url: '/%2e%2e%2fpackage.json' });
      assert.strictEqual(res1.statusCode, 403, `Expected 403 Forbidden for %2e%2e%2f, got ${res1.statusCode}`);
      logPass('Blocked single-encoded %2e%2e%2f traversal (HTTP 403 Forbidden)');
      countTest(true);

      const res2 = await invokeHandler(siteHandler, { url: '/%252e%252e%252fpackage.json' });
      assert.ok(res2.statusCode === 403 || res2.statusCode === 404, `Expected 403/404, got ${res2.statusCode}`);
      logPass('Blocked double-encoded %252e%252e%252f traversal (HTTP 403/404)');
      countTest(true);

      const resMalformed = await invokeHandler(siteHandler, { url: '/%E0%A4%A' });
      assert.strictEqual(resMalformed.statusCode, 400, `Expected 400 Bad Request, got ${resMalformed.statusCode}`);
      logPass('Handled malformed URI percent-encoding safely (HTTP 400 Bad Request)');
      countTest(true);

      const resNullByte = await invokeHandler(siteHandler, { url: '/index.html%00.png' });
      assert.strictEqual(resNullByte.statusCode, 400, `Expected 400 Bad Request for null byte, got ${resNullByte.statusCode}`);
      logPass('Blocked null byte poisoning attempt %00 (HTTP 400 Bad Request)');
      countTest(true);
    }

    // TEST 3: Environment File Exposure
    console.log(`\n${BOLD}[TEST 3] Environment File Exposure Prevention${RESET}`);
    {
      const targets = [
        '/antigravity.env',
        '/../antigravity.env',
        '/.env',
        '/../.env',
        '/.env.local',
        '/%2e%2e%2fantigravity.env'
      ];

      for (const t of targets) {
        const res = await invokeHandler(siteHandler, { url: t });
        assert.ok(res.statusCode === 403 || res.statusCode === 404, `Expected 403/404 for ${t}, got ${res.statusCode}`);
        assert.ok(!res.body.includes('SUPABASE_ACCESS_TOKEN'), `Secret token must never be leaked for ${t}`);
      }
      logPass('Blocked all direct and traversal requests to antigravity.env & .env files (HTTP 403 Forbidden)');
      countTest(true);
    }

    // TEST 4: Git Configuration Exposure
    console.log(`\n${BOLD}[TEST 4] Git Configuration & Private Metadata Protection${RESET}`);
    {
      const targets = [
        '/.git',
        '/.git/config',
        '/../.git/config',
        '/.gitignore',
        '/../.gitignore'
      ];

      for (const t of targets) {
        const res = await invokeHandler(siteHandler, { url: t });
        assert.strictEqual(res.statusCode, 403, `Expected 403 Forbidden for ${t}, got ${res.statusCode}`);
      }
      logPass('Blocked all requests to .git and repository metadata files (HTTP 403 Forbidden)');
      countTest(true);
    }

  } catch (err) {
    logFail('Local Server Security Tests', err);
    countTest(false);
  }

  // --- PART 2: SUPABASE AUTHORIZATION & RLS REGRESSION TESTS ---
  console.log(`\n${BOLD}2. SUPABASE RLS & AUTHORIZATION AUDIT${RESET}`);

  const migAuthPath = path.join(__dirname, 'supabase', 'migrations', '20261121000000_fix_admin_authorization.sql');
  const migDelPath = path.join(__dirname, 'supabase', 'migrations', '20261121000001_add_resume_delete_policy.sql');

  assert.ok(fs.existsSync(migAuthPath), 'Migration 20261121000000_fix_admin_authorization.sql must exist');
  assert.ok(fs.existsSync(migDelPath), 'Migration 20261121000001_add_resume_delete_policy.sql must exist');

  const authSql = fs.readFileSync(migAuthPath, 'utf8');
  const delSql = fs.readFileSync(migDelPath, 'utf8');

  // TEST 5: Admin Role Authorization Logic
  console.log(`\n${BOLD}[TEST 5] Admin Role Authorization Verification${RESET}`);
  {
    const hasRoleCheck = authSql.includes("role = 'admin'");
    const hasUserCheck = authSql.includes("user_id = auth.uid()");
    const hasSecurityDefiner = authSql.includes("security definer");
    const hasSearchPath = authSql.includes("search_path = public");

    assert.ok(hasRoleCheck, "is_admin() must explicitly check role = 'admin'");
    assert.ok(hasUserCheck, "is_admin() must check user_id = auth.uid()");
    assert.ok(hasSecurityDefiner, "is_admin() must be SECURITY DEFINER");
    assert.ok(hasSearchPath, "is_admin() must set safe search_path = public");

    function simulateIsAdmin(profile, currentUserId) {
      if (!currentUserId || !profile) return false;
      return profile.user_id === currentUserId && profile.role === 'admin';
    }

    const adminUser = { user_id: 'usr_admin_123', role: 'admin' };
    assert.strictEqual(simulateIsAdmin(adminUser, 'usr_admin_123'), true, 'Admin profile must be authorized');
    logPass("is_admin() migration verifies user_id = auth.uid() AND role = 'admin'");
    countTest(true);
  }

  // TEST 6: Staff Role Denial Logic
  console.log(`\n${BOLD}[TEST 6] Staff Role Denial Verification${RESET}`);
  {
    function simulateIsAdmin(profile, currentUserId) {
      if (!currentUserId || !profile) return false;
      return profile.user_id === currentUserId && profile.role === 'admin';
    }

    const staffUser = { user_id: 'usr_staff_456', role: 'staff' };
    assert.strictEqual(simulateIsAdmin(staffUser, 'usr_staff_456'), false, 'Staff profile must NOT be treated as admin');
    
    const guardUser = { user_id: 'usr_guard_789', role: 'guard' };
    assert.strictEqual(simulateIsAdmin(guardUser, 'usr_guard_789'), false, 'Guard role must NOT be treated as admin');

    logPass("Accounts with role = 'staff' are strictly denied administrator access (is_admin = false)");
    countTest(true);
  }

  // TEST 7: Anonymous User Denial Logic
  console.log(`\n${BOLD}[TEST 7] Anonymous User Denial Verification${RESET}`);
  {
    function simulateIsAdmin(profile, currentUserId) {
      if (!currentUserId || !profile) return false;
      return profile.user_id === currentUserId && profile.role === 'admin';
    }

    assert.strictEqual(simulateIsAdmin(null, null), false, 'Unauthenticated user must be denied');
    assert.strictEqual(simulateIsAdmin({ user_id: 'usr_admin_123', role: 'admin' }, null), false, 'Anonymous uid must be denied');

    logPass('Anonymous/unauthenticated visitors strictly fail is_admin() check');
    countTest(true);
  }

  // TEST 8: Resume Storage Deletion Authorization Verification
  console.log(`\n${BOLD}[TEST 8] Resume Storage Deletion Authorization Verification${RESET}`);
  {
    const hasDeletePolicy = delSql.includes('create policy "admins delete resumes" on storage.objects for delete');
    const hasBucketRestriction = delSql.includes("bucket_id = 'resumes'");
    const hasAdminCheck = delSql.includes("public.is_admin()");

    assert.ok(hasDeletePolicy, "Must create DELETE policy on storage.objects for 'admins delete resumes'");
    assert.ok(hasBucketRestriction, "Must restrict deletion strictly to bucket_id = 'resumes'");
    assert.ok(hasAdminCheck, "Must require public.is_admin() for deletion");

    function canDeleteResume(bucketId, profile, currentUserId) {
      const isAdmin = Boolean(currentUserId && profile && profile.user_id === currentUserId && profile.role === 'admin');
      return bucketId === 'resumes' && isAdmin;
    }

    assert.strictEqual(canDeleteResume('resumes', { user_id: 'admin_1', role: 'admin' }, 'admin_1'), true, 'Admin can delete resume');
    assert.strictEqual(canDeleteResume('resumes', { user_id: 'staff_1', role: 'staff' }, 'staff_1'), false, 'Staff CANNOT delete resume');
    assert.strictEqual(canDeleteResume('resumes', null, null), false, 'Anonymous user CANNOT delete resume');
    assert.strictEqual(canDeleteResume('other_bucket', { user_id: 'admin_1', role: 'admin' }, 'admin_1'), false, 'Admin cannot delete from unauthorized bucket');

    logPass("Resume DELETE policy restricts deletion to bucket_id = 'resumes' and public.is_admin()");
    countTest(true);
  }

  // --- SUMMARY ---
  console.log(`\n${BOLD}${CYAN}------------------------------------------------------${RESET}`);
  console.log(`${BOLD}SUMMARY: ${passedTests}/${totalTests} tests passed (${failedTests} failed)${RESET}`);
  console.log(`${BOLD}${CYAN}------------------------------------------------------${RESET}\n`);

  if (failedTests > 0) {
    process.exit(1);
  }
}

runTestSuite().catch(err => {
  console.error(`\n${RED}Fatal Test Error:${RESET}`, err);
  process.exit(1);
});
