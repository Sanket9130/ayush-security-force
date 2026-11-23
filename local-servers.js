const http = require('http');
const fs = require('fs');
const path = require('path');

const HOST = process.env.HOST || '127.0.0.1';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.pdf': 'application/pdf',
  '.txt': 'text/plain; charset=utf-8'
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()'
};

function sendResponse(res, statusCode, headers, body) {
  res.writeHead(statusCode, { ...SECURITY_HEADERS, ...headers });
  if (body) {
    res.end(body);
  } else {
    res.end();
  }
}

function createHandler(dir) {
  const rootDir = path.resolve(dir);

  return function requestHandler(req, res) {
    // 1. Only allow safe HTTP methods
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      sendResponse(res, 405, { 'Content-Type': 'text/plain', 'Allow': 'GET, HEAD' }, 'Method Not Allowed');
      return;
    }

    // 2. Safely decode URL paths and handle malformed encoding
    let decodedUrl;
    try {
      const urlPath = (req.url || '/').split('?')[0];
      decodedUrl = decodeURIComponent(urlPath);
    } catch (err) {
      sendResponse(res, 400, { 'Content-Type': 'text/plain' }, 'Bad Request: Malformed URL encoding');
      return;
    }

    // Prevent null byte injections
    if (decodedUrl.indexOf('\0') !== -1) {
      sendResponse(res, 400, { 'Content-Type': 'text/plain' }, 'Bad Request: Null byte detected');
      return;
    }

    // Default root request to index.html
    let targetPath = decodedUrl.trim();
    if (targetPath === '' || targetPath === '/') {
      targetPath = '/index.html';
    }

    // 3. Resolve path and strictly enforce root directory boundary
    // Normalize targetPath removing redundant slashes
    const cleanRelative = targetPath.startsWith('/') ? targetPath.slice(1) : targetPath;
    const absolutePath = path.resolve(rootDir, cleanRelative);

    // Verify absolutePath is strictly within rootDir
    if (!absolutePath.startsWith(rootDir + path.sep) && absolutePath !== rootDir && absolutePath !== path.join(rootDir, 'index.html')) {
      sendResponse(res, 403, { 'Content-Type': 'text/plain' }, 'Forbidden: Path traversal detected');
      return;
    }

    // 4. Prevent access to sensitive/hidden files (.env, .git, antigravity.env, etc.)
    const segments = absolutePath.split(path.sep);
    const hasHiddenOrSensitive = segments.some(seg => {
      const lower = seg.toLowerCase();
      return (
        lower.startsWith('.') ||
        lower.endsWith('.env') ||
        lower.includes('antigravity.env') ||
        lower === '.git'
      );
    });

    if (hasHiddenOrSensitive) {
      sendResponse(res, 403, { 'Content-Type': 'text/plain' }, 'Forbidden: Access to sensitive file denied');
      return;
    }

    // 5. Verify file exists and is a regular file
    fs.stat(absolutePath, (err, stats) => {
      if (err) {
        if (err.code === 'ENOENT') {
          sendResponse(res, 404, { 'Content-Type': 'text/plain' }, 'Not Found');
        } else {
          sendResponse(res, 500, { 'Content-Type': 'text/plain' }, 'Internal Server Error');
        }
        return;
      }

      if (!stats.isFile()) {
        sendResponse(res, 403, { 'Content-Type': 'text/plain' }, 'Forbidden: Cannot access non-file resource');
        return;
      }

      const ext = path.extname(absolutePath).toLowerCase();
      const contentType = MIME_TYPES[ext] || 'application/octet-stream';

      if (req.method === 'HEAD') {
        sendResponse(res, 200, {
          'Content-Type': contentType,
          'Content-Length': stats.size
        });
        return;
      }

      fs.readFile(absolutePath, (readErr, data) => {
        if (readErr) {
          sendResponse(res, 500, { 'Content-Type': 'text/plain' }, 'Error reading file');
          return;
        }

        sendResponse(res, 200, {
          'Content-Type': contentType,
          'Content-Length': stats.size
        }, data);
      });
    });
  };
}

function createServer(dir, port) {
  const handler = createHandler(dir);
  const server = http.createServer(handler);

  server.listen(port, HOST, () => {
    console.log(`Serving ${dir} on http://${HOST}:${port}`);
  });

  return server;
}

// Only launch standalone daemon servers when executed directly from CLI
if (require.main === module) {
  const s1 = createServer(path.join(__dirname, 'site'), 3000);
  const s2 = createServer(path.join(__dirname, 'admin'), 3001);

  process.on('SIGTERM', () => { s1.close(); s2.close(); process.exit(0); });
  process.on('SIGINT', () => { s1.close(); s2.close(); process.exit(0); });
}

module.exports = { createServer, createHandler, MIME_TYPES, SECURITY_HEADERS };
