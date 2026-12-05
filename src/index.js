function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256(key, data) {
  const enc = new TextEncoder();
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    typeof key === 'string' ? enc.encode(key) : key,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return crypto.subtle.sign('HMAC', cryptoKey, enc.encode(data));
}

async function sha256Hex(data) {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(data));
  return toHex(digest);
}

async function createPresignedPutUrl({ endpoint, bucket, key, accessKeyId, secretKey, expiresIn = 300 }) {
  const url = new URL(endpoint);
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const region = 'auto';
  const service = 's3';
  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const canonicalUri = `/${bucket}/${key}`;
  const host = url.host;

  const queryParams = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${accessKeyId}/${credentialScope}`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': String(expiresIn),
    'X-Amz-SignedHeaders': 'host',
  });
  queryParams.sort();

  const canonicalRequest = [
    'PUT',
    canonicalUri,
    queryParams.toString(),
    `host:${host}\n`,
    'host',
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest),
  ].join('\n');

  const kDate = await hmacSha256(`AWS4${secretKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  const kSigning = await hmacSha256(kService, 'aws4_request');
  const signature = toHex(await hmacSha256(kSigning, stringToSign));

  queryParams.set('X-Amz-Signature', signature);
  return `${url.origin}${canonicalUri}?${queryParams.toString()}`;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders },
  });
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderSimpleMarkdown(md) {
  let html = escapeHtml(md || '');
  html = html.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_m, lang, code) => {
    const cls = lang ? ` class="language-${lang}"` : '';
    return `<pre><code${cls}>${code.trimEnd()}</code></pre>`;
  });
  html = html.replace(/!\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)/g, (_m, alt, url) => {
    return `<img src="${url}" alt="${alt}" style="max-width:100%;height:auto;display:block;margin:12px 0;" />`;
  });
  html = html.replace(/^### (.*)$/gm, '<h3>$1</h3>');
  html = html.replace(/^## (.*)$/gm, '<h2>$1</h2>');
  html = html.replace(/^# (.*)$/gm, '<h1>$1</h1>');
  html = html.replace(/\n{2,}/g, '</p><p>');
  return `<p>${html}</p>`;
}

function isAdminAuthorized(request, env) {
  if (!env.ADMIN_TOKEN) return true;
  const headerToken = request.headers.get('X-Admin-Token') || '';
  const authHeader = request.headers.get('Authorization') || '';
  const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  return headerToken === env.ADMIN_TOKEN || bearerToken === env.ADMIN_TOKEN;
}

// 邮件通知接口: 配置 MAIL_API_KEY、MAIL_FROM、NOTIFY_EMAIL (可选 MAIL_API_URL) 后自动发信
async function sendNotificationEmail(env, { subject, text }) {
  const apiKey = String(env.MAIL_API_KEY || '').trim();
  const fromAddr = String(env.MAIL_FROM || '').trim();
  const toAddr = String(env.NOTIFY_EMAIL || '').trim();
  const missing = [];
  if (!apiKey) missing.push('MAIL_API_KEY');
  if (!fromAddr) missing.push('MAIL_FROM');
  if (!toAddr) missing.push('NOTIFY_EMAIL');

  if (missing.length > 0) {
    return { queued: false, reason: `缺少环境变量: ${missing.join(', ')}` };
  }

  const endpoint = String(env.MAIL_API_URL || 'https://api.resend.com/emails').trim();
  const toList = toAddr.split(',').map((s) => s.trim()).filter(Boolean);

  try {
    const resp = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        from: fromAddr,
        to: toList,
        subject,
        text,
      }),
    });
    const rawBody = await resp.text().catch(() => '');
    let parsedBody = rawBody;
    try {
      parsedBody = JSON.parse(rawBody);
    } catch (_e) {
      // 非 JSON 响应保留文本
    }
    return {
      queued: resp.ok,
      status: resp.status,
      providerResponse: parsedBody,
    };
  } catch (err) {
    return {
      queued: false,
      status: 500,
      reason: err && err.message ? err.message : '发信请求异常',
    };
  }
}

async function ensureSubscribersTableSafe(env) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS subscribers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        author_id INTEGER DEFAULT 1,
        email TEXT NOT NULL UNIQUE,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
      )`
    ).run();
  } catch (_e) {
    // 忽略并发建表
  }
  try {
    await env.DB.prepare(`ALTER TABLE subscribers ADD COLUMN created_at TEXT DEFAULT CURRENT_TIMESTAMP`).run();
  } catch (_e) {
    // 列已存在时忽略
  }
}

async function ensureCommentsTableSafe(env) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        post_id INTEGER NOT NULL,
        author TEXT NOT NULL,
        content TEXT NOT NULL,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
      )`
    ).run();
  } catch (_e) {
    // 忽略并发建表
  }
}

async function ensureViewsColumnSafe(env) {
  if (!env.DB) return;
  try {
    await env.DB.prepare(`ALTER TABLE posts ADD COLUMN views INTEGER DEFAULT 0`).run();
  } catch (_e) {
    // 列已存在或并发补列时忽略
  }
}

async function incrementPostViews(env, postId) {
  if (!env.DB || !postId) return;
  const sql = `UPDATE posts SET views = COALESCE(views, 0) + 1 WHERE id = ? AND status = 'published'`;
  try {
    await env.DB.prepare(sql).bind(postId).run();
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (msg.includes('no such column') || msg.includes('views')) {
      await ensureViewsColumnSafe(env);
      try {
        await env.DB.prepare(sql).bind(postId).run();
      } catch (_e) {
        // 忽略
      }
    }
  }
}

async function queryWithViewsFallback(env, sqlWithViews, sqlWithoutViews, binds) {
  try {
    return await env.DB.prepare(sqlWithViews).bind(...binds).all();
  } catch (err) {
    const msg = String(err && err.message ? err.message : err);
    if (msg.includes('no such column') || msg.includes('views')) {
      await ensureViewsColumnSafe(env);
      try {
        return await env.DB.prepare(sqlWithViews).bind(...binds).all();
      } catch (_e) {
        return await env.DB.prepare(sqlWithoutViews).bind(...binds).all();
      }
    }
    throw err;
  }
}

async function deletePostAndMedia(env, userId, postId) {
  if (!postId) return;
  const { results } = await env.DB.prepare(
    `SELECT r2_key FROM post_media WHERE post_id = ? AND user_id = ?`
  ).bind(postId, userId).all();
  for (const item of results || []) {
    if (env.BUCKET && item.r2_key) {
      await env.BUCKET.delete(item.r2_key);
    }
  }
  await env.DB.prepare(`DELETE FROM post_media WHERE post_id = ? AND user_id = ?`).bind(postId, userId).run();
  await env.DB.prepare(`DELETE FROM posts WHERE id = ? AND user_id = ?`).bind(postId, userId).run();
}

async function cleanupUnusedPostMedia(env, userId, postId, contentMd) {
  if (!postId) return;
  const mdText = contentMd || '';
  const { results } = await env.DB.prepare(
    `SELECT id, r2_key, public_url FROM post_media WHERE post_id = ? AND user_id = ?`
  ).bind(postId, userId).all();

  for (const item of results || []) {
    const usedByUrl = item.public_url && mdText.includes(item.public_url);
    const usedByKey = item.r2_key && mdText.includes(item.r2_key);
    if (!usedByUrl && !usedByKey) {
      if (env.BUCKET && item.r2_key) {
        await env.BUCKET.delete(item.r2_key);
      }
      await env.DB.prepare(`DELETE FROM post_media WHERE id = ? AND user_id = ?`).bind(item.id, userId).run();
    }
  }
}

async function cleanupPublishedRelatedDraftsAndTrash(env, userId, currentPostId, publishedTitle, status) {
  if (!env.DB) return;

  const cleanTitle = String(publishedTitle || '').trim();
  if (status === 'published' && cleanTitle) {
    const { results: dupDrafts } = await env.DB.prepare(
      `SELECT id FROM posts WHERE user_id = ? AND status = 'draft' AND id != ? AND trim(title) = ?`
    ).bind(userId, currentPostId || 0, cleanTitle).all();
    for (const d of dupDrafts || []) {
      await deletePostAndMedia(env, userId, d.id);
    }

    const { results: dupTrash } = await env.DB.prepare(
      `SELECT id FROM posts WHERE user_id = ? AND status = 'trash' AND id != ? AND trim(title) = ?`
    ).bind(userId, currentPostId || 0, cleanTitle).all();
    for (const t of dupTrash || []) {
      await deletePostAndMedia(env, userId, t.id);
    }
  }

  const { results: drafts } = await env.DB.prepare(
    `SELECT id, title, content_md FROM posts WHERE user_id = ? AND status = 'draft' AND id != ?`
  ).bind(userId, currentPostId || 0).all();
  for (const draft of drafts || []) {
    const t = String(draft.title || '').trim();
    const c = String(draft.content_md || '').trim();
    const isEmptyTitle = !t || t === '无标题草稿';
    if (isEmptyTitle && !c) {
      await deletePostAndMedia(env, userId, draft.id);
    } else {
      await cleanupUnusedPostMedia(env, userId, draft.id, draft.content_md);
    }
  }

  const { results: trashed } = await env.DB.prepare(
    `SELECT id, content_md FROM posts WHERE user_id = ? AND status = 'trash'`
  ).bind(userId).all();
  for (const item of trashed || []) {
    await cleanupUnusedPostMedia(env, userId, item.id, item.content_md);
  }
}

async function handleApi(request, env, reqUrl) {
  const path = reqUrl.pathname;
  const method = request.method;
  const userId = 1;

  if (path.startsWith('/api/admin/') && !isAdminAuthorized(request, env)) {
    return jsonResponse({ error: 'Unauthorized' }, 401);
  }

  if (method === 'GET' && path === '/api/public/posts') {
    const uid = reqUrl.searchParams.get('uid') || '1';
    const cat = reqUrl.searchParams.get('cat');
    let whereSql = ` WHERE user_id = ? AND status = 'published'`;
    const binds = [uid];
    if (cat && cat !== '0') {
      whereSql += ` AND category_id = ?`;
      binds.push(cat);
    }
    const sqlWithViews = `SELECT id, title, post_type, category_id, COALESCE(views, 0) AS views, created_at, substr(content_md, 1, 200) AS summary FROM posts${whereSql} ORDER BY id DESC LIMIT 50`;
    const sqlWithoutViews = `SELECT id, title, post_type, category_id, 0 AS views, created_at, substr(content_md, 1, 200) AS summary FROM posts${whereSql} ORDER BY id DESC LIMIT 50`;
    const { results } = await queryWithViewsFallback(env, sqlWithViews, sqlWithoutViews, binds);
    return jsonResponse({ posts: results }, 200, { 'Cache-Control': 'public, max-age=300' });
  }

  const pubPostMatch = path.match(/^\/api\/public\/posts\/(\d+)$/);
  if (method === 'GET' && pubPostMatch) {
    await incrementPostViews(env, pubPostMatch[1]);
    let post;
    try {
      post = await env.DB.prepare(
        `SELECT *, COALESCE(views, 0) AS views FROM posts WHERE id = ? AND status = 'published'`
      ).bind(pubPostMatch[1]).first();
    } catch (_err) {
      post = await env.DB.prepare(
        `SELECT * FROM posts WHERE id = ? AND status = 'published'`
      ).bind(pubPostMatch[1]).first();
      if (post) post.views = 0;
    }
    if (!post) return jsonResponse({ error: 'Not found' }, 404);
    return jsonResponse({ post }, 200, { 'Cache-Control': 'public, max-age=3600' });
  }

  if (method === 'GET' && path === '/api/public/categories') {
    const uid = reqUrl.searchParams.get('uid') || '1';
    const { results } = await env.DB.prepare(
      `SELECT c.id, c.name, COUNT(p.id) AS count
       FROM categories c
       LEFT JOIN posts p ON c.id = p.category_id AND p.status = 'published'
       WHERE c.user_id = ? GROUP BY c.id`
    ).bind(uid).all();
    return jsonResponse({ categories: results });
  }

  if (method === 'POST' && path === '/api/public/subscribe') {
    await ensureSubscribersTableSafe(env);
    const { email, author_id = 1 } = await request.json();
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !cleanEmail.includes('@')) {
      return jsonResponse({ error: '邮箱格式无效' }, 400);
    }
    try {
      await env.DB.prepare(
        `INSERT OR IGNORE INTO subscribers (author_id, email) VALUES (?, ?)`
      ).bind(author_id, cleanEmail).run();
    } catch (_err) {
      await env.DB.prepare(
        `INSERT OR IGNORE INTO subscribers (email) VALUES (?)`
      ).bind(cleanEmail).run();
    }
    const mailResult = await sendNotificationEmail(env, {
      subject: `[xiaowan.uk] 新邮箱订阅: ${cleanEmail}`,
      text: `收到新的订阅邮箱: ${cleanEmail}`,
    });
    return jsonResponse({ success: true, message: '已记录订阅', mail: mailResult });
  }

  if (method === 'GET' && path === '/api/admin/subscribers') {
    await ensureSubscribersTableSafe(env);
    let rows = [];
    try {
      const { results } = await env.DB.prepare(
        `SELECT id, email, COALESCE(created_at, '') AS created_at FROM subscribers ORDER BY id DESC LIMIT 500`
      ).all();
      rows = results || [];
    } catch (_err) {
      const { results } = await env.DB.prepare(
        `SELECT rowid AS id, email, '' AS created_at FROM subscribers ORDER BY rowid DESC LIMIT 500`
      ).all();
      rows = results || [];
    }
    return jsonResponse({ total: rows.length, subscribers: rows });
  }

  const adminSubDelMatch = path.match(/^\/api\/admin\/subscribers\/(\d+)$/);
  if (method === 'DELETE' && adminSubDelMatch) {
    await ensureSubscribersTableSafe(env);
    const subId = adminSubDelMatch[1];
    try {
      await env.DB.prepare(`DELETE FROM subscribers WHERE id = ?`).bind(subId).run();
    } catch (_err) {
      await env.DB.prepare(`DELETE FROM subscribers WHERE rowid = ?`).bind(subId).run();
    }
    return jsonResponse({ success: true });
  }

  const postCommentsMatch = path.match(/^\/api\/public\/posts\/(\d+)\/comments$/);
  if (method === 'GET' && postCommentsMatch) {
    await ensureCommentsTableSafe(env);
    const { results } = await env.DB.prepare(
      `SELECT id, post_id, author, content, created_at FROM comments WHERE post_id = ? ORDER BY id DESC LIMIT 100`
    ).bind(postCommentsMatch[1]).all();
    return jsonResponse({ comments: results || [] });
  }

  if (method === 'POST' && path === '/api/public/comments') {
    await ensureCommentsTableSafe(env);
    const { post_id, author, content } = await request.json();
    const cleanContent = String(content || '').trim();
    const cleanAuthor = String(author || '').trim().slice(0, 32) || '访客';
    if (!post_id || !cleanContent) {
      return jsonResponse({ error: '请填写留言内容' }, 400);
    }
    const row = await env.DB.prepare(
      `INSERT INTO comments (post_id, author, content) VALUES (?, ?, ?) RETURNING id, post_id, author, content, created_at`
    ).bind(post_id, cleanAuthor, cleanContent).first();
    const mailResult = await sendNotificationEmail(env, {
      subject: `[xiaowan.uk] 文章 #${post_id} 新留言 (${cleanAuthor})`,
      text: `文章 ID: ${post_id}\n留言人: ${cleanAuthor}\n内容:\n${cleanContent}`,
    });
    return jsonResponse({ success: true, comment: row, mail: mailResult });
  }

  if (method === 'POST' && path === '/api/admin/posts/init') {
    const row = await env.DB.prepare(
      `INSERT INTO posts (user_id, title, content_md, status) VALUES (?, '无标题草稿', '', 'draft') RETURNING id`
    ).bind(userId).first();
    return jsonResponse({ id: row.id });
  }

  if (method === 'POST' && path === '/api/admin/posts/save') {
    const { id, title, content_md, category_id, post_type, status } = await request.json();
    const targetStatus = status || 'published';
    let savedId = id;
    if (id) {
      await env.DB.prepare(
        `UPDATE posts SET title = ?, content_md = ?, category_id = ?, post_type = ?, status = ?, updated_at = CURRENT_TIMESTAMP
         WHERE id = ? AND user_id = ?`
      ).bind(title, content_md, category_id || 1, post_type || 'essay', targetStatus, id, userId).run();
      await cleanupUnusedPostMedia(env, userId, id, content_md);
    } else {
      const row = await env.DB.prepare(
        `INSERT INTO posts (user_id, title, content_md, category_id, post_type, status) VALUES (?, ?, ?, ?, ?, ?) RETURNING id`
      ).bind(userId, title, content_md, category_id || 1, post_type || 'essay', targetStatus).first();
      savedId = row.id;
      await cleanupUnusedPostMedia(env, userId, savedId, content_md);
    }
    await cleanupPublishedRelatedDraftsAndTrash(env, userId, savedId, title, targetStatus);
    return jsonResponse({ success: true, id: savedId });
  }

  if (method === 'GET' && path === '/api/admin/posts') {
    const status = reqUrl.searchParams.get('status') || 'all';
    const categoryId = reqUrl.searchParams.get('category_id');
    let whereSql = ` WHERE p.user_id = ?`;
    const binds = [userId];
    if (status !== 'all') {
      whereSql += ` AND p.status = ?`;
      binds.push(status);
    }
    if (categoryId) {
      whereSql += ` AND p.category_id = ?`;
      binds.push(categoryId);
    }
    const sqlWithViews = `SELECT p.id, p.title, p.status, p.post_type, p.category_id, COALESCE(p.views, 0) AS views, p.created_at, c.name AS category_name FROM posts p LEFT JOIN categories c ON p.category_id = c.id${whereSql} ORDER BY p.updated_at DESC`;
    const sqlWithoutViews = `SELECT p.id, p.title, p.status, p.post_type, p.category_id, 0 AS views, p.created_at, c.name AS category_name FROM posts p LEFT JOIN categories c ON p.category_id = c.id${whereSql} ORDER BY p.updated_at DESC`;
    const { results } = await queryWithViewsFallback(env, sqlWithViews, sqlWithoutViews, binds);
    return jsonResponse({ posts: results });
  }

  const adminPostMatch = path.match(/^\/api\/admin\/posts\/(\d+)$/);
  if (method === 'GET' && adminPostMatch) {
    let post;
    try {
      post = await env.DB.prepare(
        `SELECT *, COALESCE(views, 0) AS views FROM posts WHERE id = ? AND user_id = ?`
      ).bind(adminPostMatch[1], userId).first();
    } catch (_err) {
      post = await env.DB.prepare(
        `SELECT * FROM posts WHERE id = ? AND user_id = ?`
      ).bind(adminPostMatch[1], userId).first();
      if (post) post.views = 0;
    }
    return jsonResponse({ post });
  }

  if (method === 'DELETE' && adminPostMatch) {
    const postId = adminPostMatch[1];
    const hard = reqUrl.searchParams.get('hard') === 'true';
    if (!hard) {
      await env.DB.prepare(
        `UPDATE posts SET status = 'trash' WHERE id = ? AND user_id = ?`
      ).bind(postId, userId).run();
      return jsonResponse({ success: true });
    }
    await deletePostAndMedia(env, userId, postId);
    return jsonResponse({ success: true });
  }

  if (method === 'POST' && path === '/api/admin/categories') {
    const { name } = await request.json();
    const cat = await env.DB.prepare(
      `INSERT INTO categories (user_id, name) VALUES (?, ?) RETURNING id, name`
    ).bind(userId, name).first();
    return jsonResponse({ category: cat });
  }

  if (method === 'POST' && path === '/api/admin/upload-url') {
    const { post_id, ext = 'webp', contentType } = await request.json();
    if (!post_id) return jsonResponse({ error: '缺少 post_id' }, 400);

    const safeExt = String(ext || 'webp').replace(/[^a-zA-Z0-9]/g, '').toLowerCase() || 'webp';
    const r2Key = `u${userId}/post_${post_id}/${Date.now()}.${safeExt}`;
    const publicDomain = (env.R2_PUBLIC_DOMAIN || '').replace(/\/+$/, '');
    const publicUrl = publicDomain ? `${publicDomain}/${r2Key}` : `${reqUrl.origin}/api/public/media/${r2Key}`;
    const bucketName = env.R2_BUCKET_NAME || 'blog-media';

    let uploadUrl;
    if (env.R2_ENDPOINT && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY) {
      uploadUrl = await createPresignedPutUrl({
        endpoint: env.R2_ENDPOINT,
        bucket: bucketName,
        key: r2Key,
        accessKeyId: env.R2_ACCESS_KEY_ID,
        secretKey: env.R2_SECRET_ACCESS_KEY,
      });
    } else {
      const targetUrl = new URL('/api/admin/upload', reqUrl.origin);
      targetUrl.searchParams.set('key', r2Key);
      if (contentType) targetUrl.searchParams.set('type', contentType);
      uploadUrl = targetUrl.toString();
    }

    await env.DB.prepare(
      `INSERT INTO post_media (user_id, post_id, r2_key, public_url) VALUES (?, ?, ?, ?)`
    ).bind(userId, post_id, r2Key, publicUrl).run();

    return jsonResponse({ uploadUrl, publicUrl, r2Key });
  }

  if (method === 'PUT' && path === '/api/admin/upload') {
    const key = reqUrl.searchParams.get('key');
    if (!key) return jsonResponse({ error: '缺少 key' }, 400);
    if (!env.BUCKET) return jsonResponse({ error: '未绑定 BUCKET' }, 500);
    if (!request.body) return jsonResponse({ error: '上传内容为空' }, 400);

    const type = reqUrl.searchParams.get('type') || request.headers.get('Content-Type') || 'application/octet-stream';
    await env.BUCKET.put(key, request.body, {
      httpMetadata: { contentType: type },
    });
    return jsonResponse({ success: true, key });
  }

  return jsonResponse({ error: 'Not Found' }, 404);
}

async function renderPublicPostPage(env, postId) {
  await incrementPostViews(env, postId);
  let post;
  try {
    post = await env.DB.prepare(
      `SELECT id, title, content_md, COALESCE(views, 0) AS views, created_at FROM posts WHERE id = ? AND status = 'published'`
    ).bind(postId).first();
  } catch (_err) {
    post = await env.DB.prepare(
      `SELECT id, title, content_md, created_at FROM posts WHERE id = ? AND status = 'published'`
    ).bind(postId).first();
    if (post) post.views = 0;
  }

  if (!post) {
    return new Response('<h1>404 Not Found</h1>', {
      status: 404,
      headers: { 'Content-Type': 'text/html; charset=utf-8' },
    });
  }

  const bodyHtml = renderSimpleMarkdown(post.content_md);
  const safePostId = Number(post.id);
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${escapeHtml(post.title)} - xiaowan.uk</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { max-width: 820px; margin: 32px auto 64px; padding: 0 20px; font-family: "Microsoft YaHei", sans-serif; line-height: 1.75; color: #222; background: #fff; }
    .top-nav { margin-bottom: 18px; font-size: 13px; }
    .top-nav a { color: #2b6695; text-decoration: none; }
    .top-nav a:hover { text-decoration: underline; }
    h1 { margin-bottom: 8px; font-size: 24px; }
    .meta { color: #666; font-size: 13px; margin-bottom: 24px; padding-bottom: 12px; border-bottom: 1px solid #e5eef7; }
    .content p { margin-bottom: 14px; }
    pre { background: #161b22; color: #e6edf3; padding: 12px; border-radius: 4px; overflow-x: auto; margin: 12px 0; }
    code { font-family: monospace; }
    .box { margin-top: 28px; padding: 16px; border: 1px solid #d8dfea; background: #f4f7fb; border-radius: 3px; }
    .box h2 { font-size: 15px; color: #2b547e; margin-bottom: 10px; }
    .row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
    input, textarea { width: 100%; padding: 8px 10px; border: 1px solid #b5cce4; border-radius: 2px; background: #fff; color: #222; font-size: 13px; }
    .row input { flex: 1; min-width: 180px; }
    textarea { min-height: 80px; resize: vertical; margin-bottom: 8px; }
    button { padding: 7px 14px; background: #5c8ec6; color: #fff; border: none; border-radius: 2px; cursor: pointer; font-size: 13px; font-weight: bold; }
    button:hover { background: #4778b0; }
    .msg { font-size: 12px; color: #2b6695; margin-top: 6px; min-height: 18px; }
    .comment-list { margin-top: 14px; display: flex; flex-direction: column; gap: 10px; }
    .comment-item { padding: 10px 12px; background: #fff; border: 1px solid #e1e8f0; border-radius: 2px; font-size: 13px; }
    .comment-head { color: #666; font-size: 12px; margin-bottom: 4px; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="top-nav"><a href="/">← 返回 xiaowan.uk 首页</a></div>
  <h1>${escapeHtml(post.title)}</h1>
  <div class="meta">发布时间: ${escapeHtml(post.created_at)} · 阅读: ${Number(post.views || 0)}</div>
  <div class="content">${bodyHtml}</div>

  <section class="box">
    <h2>邮件订阅更新</h2>
    <form class="row" onsubmit="submitSubscribe(event)">
      <input type="email" id="subEmail" placeholder="输入你的邮箱..." required />
      <button type="submit">订阅</button>
    </form>
    <div class="msg" id="subMsg"></div>
  </section>

  <section class="box">
    <h2>留言</h2>
    <form onsubmit="submitComment(event)">
      <div class="row">
        <input type="text" id="cmtAuthor" placeholder="昵称 (可选, 默认访客)" maxlength="32" />
      </div>
      <textarea id="cmtContent" placeholder="写下你的想法或问题..." required></textarea>
      <button type="submit">提交留言</button>
    </form>
    <div class="msg" id="cmtMsg"></div>
    <div class="comment-list" id="commentList"></div>
  </section>

  <script>
    const POST_ID = ${safePostId};

    function esc(s) {
      return String(s || '')
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;');
    }

    async function submitSubscribe(e) {
      e.preventDefault();
      const emailEl = document.getElementById('subEmail');
      const msgEl = document.getElementById('subMsg');
      const email = emailEl.value.trim();
      const res = await fetch('/api/public/subscribe', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, author_id: 1 })
      });
      const data = await res.json();
      if (res.ok) {
        emailEl.value = '';
        msgEl.textContent = data.message || '已记录订阅';
      } else {
        msgEl.textContent = data.error || '提交失败';
      }
    }

    async function loadComments() {
      const res = await fetch('/api/public/posts/' + POST_ID + '/comments');
      const data = await res.json();
      const box = document.getElementById('commentList');
      const list = data.comments || [];
      if (!list.length) {
        box.innerHTML = '<div style="color:#777;font-size:12px;">暂无留言</div>';
        return;
      }
      box.innerHTML = list.map((c) => (
        '<div class="comment-item">' +
          '<div class="comment-head"><span><strong>' + esc(c.author) + '</strong></span><span>' + esc(c.created_at || '') + '</span></div>' +
          '<div>' + esc(c.content) + '</div>' +
        '</div>'
      )).join('');
    }

    async function submitComment(e) {
      e.preventDefault();
      const authorEl = document.getElementById('cmtAuthor');
      const contentEl = document.getElementById('cmtContent');
      const msgEl = document.getElementById('cmtMsg');
      const content = contentEl.value.trim();
      if (!content) return;
      const res = await fetch('/api/public/comments', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          post_id: POST_ID,
          author: authorEl.value.trim(),
          content
        })
      });
      const data = await res.json();
      if (res.ok) {
        contentEl.value = '';
        msgEl.textContent = '留言已提交';
        await loadComments();
      } else {
        msgEl.textContent = data.error || '提交失败';
      }
    }

    loadComments();
  </script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: { 'Content-Type': 'text/html; charset=utf-8' },
  });
}

export default {
  async fetch(request, env) {
    const reqUrl = new URL(request.url);
    if (reqUrl.pathname.startsWith('/api/')) {
      try {
        return await handleApi(request, env, reqUrl);
      } catch (err) {
        return jsonResponse({ error: err.message || 'Server Error' }, 500);
      }
    }
    const postPageMatch = reqUrl.pathname.match(/^\/post\/(\d+)$/);
    if (request.method === 'GET' && postPageMatch) {
      return renderPublicPostPage(env, postPageMatch[1]);
    }
    return env.ASSETS.fetch(request);
  },
};