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
    // 清理草稿箱中与已发布文章同标题的草稿
    const { results: dupDrafts } = await env.DB.prepare(
      `SELECT id FROM posts WHERE user_id = ? AND status = 'draft' AND id != ? AND trim(title) = ?`
    ).bind(userId, currentPostId || 0, cleanTitle).all();
    for (const d of dupDrafts || []) {
      await deletePostAndMedia(env, userId, d.id);
    }

    // 清理回收站中与已发布文章同标题的冗余文章及对应媒体
    const { results: dupTrash } = await env.DB.prepare(
      `SELECT id FROM posts WHERE user_id = ? AND status = 'trash' AND id != ? AND trim(title) = ?`
    ).bind(userId, currentPostId || 0, cleanTitle).all();
    for (const t of dupTrash || []) {
      await deletePostAndMedia(env, userId, t.id);
    }
  }

  // 清理草稿箱中的空草稿与草稿未引用图片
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

  // 清理回收站中未被正引用的无用 R2 图片与孤立媒体记录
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
    const { email, author_id = 1 } = await request.json();
    if (!email || !email.includes('@')) return jsonResponse({ error: '邮箱格式无效' }, 400);
    await env.DB.prepare(
      `INSERT OR IGNORE INTO subscribers (author_id, email) VALUES (?, ?)`
    ).bind(author_id, email.trim()).run();
    return jsonResponse({ success: true, message: '订阅成功' });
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
  const html = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <title>${escapeHtml(post.title)} - XIAOWAN.UK</title>
  <style>
    body { max-width: 820px; margin: 40px auto; padding: 0 20px; font-family: "Microsoft YaHei", sans-serif; line-height: 1.75; color: #222; }
    h1 { margin-bottom: 8px; }
    .meta { color: #666; font-size: 13px; margin-bottom: 24px; }
    pre { background: #161b22; color: #e6edf3; padding: 12px; border-radius: 4px; overflow-x: auto; }
    code { font-family: monospace; }
  </style>
</head>
<body>
  <h1>${escapeHtml(post.title)}</h1>
  <div class="meta">发布时间: ${escapeHtml(post.created_at)} · 阅读量: ${Number(post.views || 0)}</div>
  <div class="content">${bodyHtml}</div>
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