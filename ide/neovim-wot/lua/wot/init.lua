-- Native Neovim Source Control integration for Project Wot (`ide/neovim-wot/lua/wot/init.lua`).
--
-- Connects to `wot _daemon`'s local `scm-server` (`~/.local/state/wot/scm.sock` on Linux/macOS
-- or `\\.\pipe\wot-scm-<user>` on Windows) over `vim.uv.new_pipe(false)` with local cookie auth,
-- providing signcolumn/extmark gutter hunks (`+`, `~`, `-`), inline blame virtual text,
-- `<leader>wr` hunk revert, `<leader>ws` interactive status buffer, and `vim.notify` `wot_radar`
-- collision warnings — with zero `.git` dependency.

local M = {}

local uv = vim.uv or vim.loop

local WIRE_VERSION = 1
local MAX_CONTROL_FRAME = 4 * 1024 * 1024
local ERLANG_ETF_MAGIC = 131

local ns_hunks = vim.api.nvim_create_namespace("wot_scm_hunks")
local ns_blame = vim.api.nvim_create_namespace("wot_scm_blame")

local req_counter = 0

local default_config = {
  socket_path = nil,
  cookie_path = nil,
  protocol = "auto", -- "auto" | "frame" | "jsonl"
  inline_blame = true,
  radar_notify = true,
  poll_interval_ms = 3000,
  sign_priority = 20,
  signs = {
    add = { text = "+", hl = "WotSignAdd" },
    change = { text = "~", hl = "WotSignChange" },
    delete = { text = "-", hl = "WotSignDelete" },
  },
  mappings = {
    enabled = true,
    revert_hunk = "<leader>wr",
    status = "<leader>ws",
    toggle_blame = "<leader>wb",
  },
}

local state = {
  config = vim.deepcopy(default_config),
  initialized = false,
  blame_enabled = true,
  timer = nil,
  seen_radar = {},
  blame_cache = {}, -- [bufnr] = { tick = number, path = string, by_line = table }
  last_status = nil, -- latest `scm_status` payload
  status_bufnr = nil,
  status_line_paths = {}, -- [line_1based] = abs_path
}

-- ── Platform, Socket Endpoint, Workspace Root & Cookie Discovery ────────────

local function is_windows()
  if vim.fn and vim.fn.has("win32") == 1 then
    return true
  end
  local uname = uv.os_uname()
  return uname ~= nil and uname.sysname ~= nil and uname.sysname:find("Windows", 1, true) ~= nil
end

local function path_sep()
  if is_windows() then
    return "\\"
  end
  return "/"
end

local function join_path(...)
  local sep = path_sep()
  local parts = { ... }
  local out = {}
  for i = 1, #parts do
    local p = parts[i]
    if p and p ~= "" then
      if #out > 0 then
        p = p:gsub("^[/\\]+", "")
      end
      if i < #parts then
        p = p:gsub("[/\\]+$", "")
      end
      table.insert(out, p)
    end
  end
  return table.concat(out, sep)
end

local function file_exists(p)
  if not p or p == "" then
    return false
  end
  local st = uv.fs_stat(p)
  return st ~= nil
end

local function read_trimmed_file(p)
  if not p or p == "" then
    return nil
  end
  local fd = uv.fs_open(p, "r", 256) -- 0400
  if not fd then
    return nil
  end
  local st = uv.fs_fstat(fd)
  if not st or st.size <= 0 or st.size > 65536 then
    uv.fs_close(fd)
    return nil
  end
  local data = uv.fs_read(fd, st.size, 0)
  uv.fs_close(fd)
  if not data then
    return nil
  end
  local trimmed = data:gsub("^%s+", ""):gsub("%s+$", "")
  if trimmed == "" then
    return nil
  end
  return trimmed
end

function M.resolve_state_dir()
  local explicit = vim.env.WOT_STATE_DIR
  if explicit and explicit ~= "" then
    return explicit
  end
  local home = uv.os_homedir() or vim.env.HOME or ""
  if is_windows() then
    local local_app = vim.env.LOCALAPPDATA or join_path(home, "AppData", "Local")
    return join_path(local_app, "wot")
  end
  local xdg = vim.env.XDG_STATE_HOME
  if xdg and xdg ~= "" then
    return join_path(xdg, "wot")
  end
  return join_path(home, ".local", "state", "wot")
end

function M.resolve_socket_path()
  if state.config.socket_path and state.config.socket_path ~= "" then
    return state.config.socket_path
  end
  local env_sock = vim.env.WOT_SCM_SOCK
  if env_sock and env_sock ~= "" then
    return env_sock
  end
  if is_windows() then
    local raw_user = vim.env.USERNAME or vim.env.USER or "user"
    local user = raw_user:gsub("[^A-Za-z0-9_%-]", "_")
    if user == "" then
      user = "user"
    end
    return "\\\\.\\pipe\\wot-scm-" .. user
  end
  return join_path(M.resolve_state_dir(), "scm.sock")
end

function M.read_cookie()
  local candidates = {}
  if state.config.cookie_path and state.config.cookie_path ~= "" then
    table.insert(candidates, state.config.cookie_path)
  end
  if vim.env.WOT_SCM_COOKIE and vim.env.WOT_SCM_COOKIE ~= "" then
    table.insert(candidates, vim.env.WOT_SCM_COOKIE)
  end
  local sdir = M.resolve_state_dir()
  local names = { "daemon.cookie", "scm.cookie", "cookie", "token" }
  for i = 1, #names do
    table.insert(candidates, join_path(sdir, names[i]))
  end
  for i = 1, #candidates do
    local tok = read_trimmed_file(candidates[i])
    if tok then
      return tok
    end
  end
  return nil
end

--- Walk upward from `start_dir` locating `.wot-ws` or `.wot` (never `.git`).
function M.find_workspace_root(start_path)
  local base = start_path
  if not base or base == "" then
    base = uv.cwd() or "."
  end
  local st = uv.fs_stat(base)
  if st and st.type ~= "directory" then
    base = vim.fs.dirname(base)
  end
  local cur = vim.fs.normalize(base)
  while cur and cur ~= "" do
    if file_exists(join_path(cur, ".wot-ws")) or file_exists(join_path(cur, ".wot")) then
      return cur
    end
    local parent = vim.fs.dirname(cur)
    if not parent or parent == cur then
      break
    end
    cur = parent
  end
  return vim.fs.normalize(uv.cwd() or base)
end

local function is_windows_drive_path(p)
  return p:match("^[A-Za-z]:[/\\]") ~= nil or p:match("^//") ~= nil or p:match("^\\\\") ~= nil
end

local function relative_posix_path(ws_root, abs_file)
  if not ws_root or ws_root == "" or not abs_file or abs_file == "" then
    return nil
  end
  local norm_root = vim.fs.normalize(ws_root)
  local norm_file = vim.fs.normalize(abs_file)
  local case_insensitive = is_windows() or is_windows_drive_path(norm_root) or is_windows_drive_path(norm_file)
  if case_insensitive then
    norm_root = norm_root:gsub("\\", "/")
    norm_file = norm_file:gsub("\\", "/")
  end
  norm_root = norm_root:gsub("/+$", "")
  local cmp_root = case_insensitive and norm_root:lower() or norm_root
  local cmp_file = case_insensitive and norm_file:lower() or norm_file
  local prefix = cmp_root .. "/"
  if cmp_file:sub(1, #prefix) ~= prefix then
    return nil
  end
  local rel = norm_file:sub(#norm_root + 2)
  if rel == "" or rel == ".." or rel:sub(1, 3) == "../" then
    return nil
  end
  return rel
end

-- ── Binary Framing + JSON-Line Wire Codec (Lua 5.1 / LuaJIT Safe) ──────────

local function encode_u32_be(n)
  local b1 = math.floor(n / 16777216) % 256
  local b2 = math.floor(n / 65536) % 256
  local b3 = math.floor(n / 256) % 256
  local b4 = n % 256
  return string.char(b1, b2, b3, b4)
end

local function decode_u32_be(s, pos)
  local b1, b2, b3, b4 = string.byte(s, pos, pos + 3)
  return ((b1 * 256 + b2) * 256 + b3) * 256 + b4
end

function M.encode_wire_request(payload_tbl, wire_mode)
  local json_bytes = vim.json.encode(payload_tbl)
  if wire_mode == "jsonl" then
    return json_bytes .. "\n"
  end
  local json_len = #json_bytes
  local frame_len = 4 + json_len
  if frame_len > MAX_CONTROL_FRAME then
    error(string.format("wot: frame length %d exceeds maximum %d", frame_len, MAX_CONTROL_FRAME))
  end
  return encode_u32_be(frame_len) .. encode_u32_be(json_len) .. json_bytes
end

--- Incremental decoder returning `(reply_tbl, remainder)` when complete, `(nil, buf)` when
--- waiting for more bytes, or throwing an error on ETF byte 131 / oversized frames.
function M.try_decode_wire_reply(buf)
  if not buf or #buf == 0 then
    return nil, buf
  end
  local first = string.byte(buf, 1)
  if first == ERLANG_ETF_MAGIC then
    error("wot: rejected Erlang External Term Format (byte 131)")
  end

  -- Auto-detect JSON-line responses (`{...}\n`).
  if first == 123 or first == 32 or first == 9 or first == 10 or first == 13 then
    local nl = buf:find("\n", 1, true)
    if not nl then
      if #buf > MAX_CONTROL_FRAME then
        error("wot: JSON-line reply exceeded maximum control frame size")
      end
      return nil, buf
    end
    local line = buf:sub(1, nl - 1):gsub("^%s+", ""):gsub("%s+$", "")
    local rest = buf:sub(nl + 1)
    if line == "" then
      return M.try_decode_wire_reply(rest)
    end
    local decoded = vim.json.decode(line)
    return decoded, rest
  end

  -- Binary frame: `<<FrameLen:32/big, JsonLen:32/big, JsonHeader/binary, RawPayload/binary>>`.
  if #buf < 4 then
    return nil, buf
  end
  local frame_len = decode_u32_be(buf, 1)
  if frame_len > MAX_CONTROL_FRAME then
    error(string.format("wot: frame length %d exceeds maximum %d", frame_len, MAX_CONTROL_FRAME))
  end
  if frame_len < 4 then
    error(string.format("wot: invalid frame length %d", frame_len))
  end
  if #buf >= 5 and string.byte(buf, 5) == ERLANG_ETF_MAGIC then
    error("wot: rejected wrapped Erlang External Term Format (byte 131)")
  end
  if #buf < 8 then
    return nil, buf
  end
  local json_len = decode_u32_be(buf, 5)
  if json_len == 0 or (4 + json_len) > frame_len then
    error(string.format("wot: invalid frame lengths (frame=%d, json=%d)", frame_len, json_len))
  end
  local total_len = 4 + frame_len
  if #buf < total_len then
    return nil, buf
  end
  local json_slice = buf:sub(9, 8 + json_len)
  local rest = buf:sub(total_len + 1)
  local decoded = vim.json.decode(json_slice)
  return decoded, rest
end

local function next_req_id()
  req_counter = req_counter + 1
  local hr = uv.hrtime and uv.hrtime() or os.time()
  return string.format("nvim-%d-%d", hr, req_counter)
end

-- ── Async `vim.uv.new_pipe(false)` RPC Client ───────────────────────────────

local function send_pipe_rpc(op, params, wire_mode, callback)
  local pipe = uv.new_pipe(false)
  if not pipe then
    vim.schedule(function()
      callback("wot: failed to allocate libuv pipe", nil)
    end)
    return
  end

  local sock_path = M.resolve_socket_path()
  local req_tbl = {
    v = WIRE_VERSION,
    req_id = next_req_id(),
    op = op,
  }
  local cookie = M.read_cookie()
  if cookie then
    req_tbl.token = cookie
  end
  if params then
    for k, v in pairs(params) do
      req_tbl[k] = v
    end
  end

  local ok_enc, wire_bytes = pcall(M.encode_wire_request, req_tbl, wire_mode)
  if not ok_enc then
    pipe:close()
    vim.schedule(function()
      callback(tostring(wire_bytes), nil)
    end)
    return
  end

  local settled = false
  local acc = ""

  local function finish(err_msg, data)
    if settled then
      return
    end
    settled = true
    if not pipe:is_closing() then
      pcall(function()
        pipe:read_stop()
      end)
      pipe:close()
    end
    vim.schedule(function()
      callback(err_msg, data)
    end)
  end

  pipe:connect(sock_path, function(conn_err)
    if conn_err then
      finish("wot: cannot connect to scm-server (" .. sock_path .. "): " .. tostring(conn_err), nil)
      return
    end

    pipe:read_start(function(read_err, chunk)
      if read_err then
        finish("wot: scm-server read error: " .. tostring(read_err), nil)
        return
      end
      if not chunk then
        finish("wot: scm-server closed pipe before reply", nil)
        return
      end
      acc = acc .. chunk
      local ok_dec, reply, rest = pcall(M.try_decode_wire_reply, acc)
      if not ok_dec then
        finish(tostring(reply), nil)
        return
      end
      if not reply then
        return
      end
      acc = rest
      if reply.ok then
        finish(nil, reply.data or {})
      else
        local code = (reply.err and reply.err.code) or "scm_error"
        local msg = (reply.err and reply.err.msg) or "scm-server error"
        finish(code .. ": " .. msg, nil)
      end
    end)

    pipe:write(wire_bytes, function(write_err)
      if write_err then
        finish("wot: scm-server write error: " .. tostring(write_err), nil)
      end
    end)
  end)
end

function M.request(op, params, callback)
  local proto = state.config.protocol or "auto"
  local primary = proto == "jsonl" and "jsonl" or "frame"
  send_pipe_rpc(op, params, primary, function(err, data)
    if err and proto == "auto" and primary == "frame" and err:find("closed pipe", 1, true) then
      send_pipe_rpc(op, params, "jsonl", callback)
      return
    end
    callback(err, data)
  end)
end

-- ── Gutter Hunk Signs (`+`, `~`, `-`) & Hunk Revert ─────────────────────────

local function hunk_counts(h)
  local old_c = h.old_lines or h.old_count or 0
  local new_c = h.new_lines or h.new_count or 0
  return old_c, new_c
end

function M.find_hunk_at_line(hunks, line_1based)
  if not hunks then
    return nil
  end
  for i = 1, #hunks do
    local h = hunks[i]
    local _, new_c = hunk_counts(h)
    local idx = h.hunk_idx
    if idx == nil then
      idx = i - 1 -- 0-based index expected by `scm_revert_hunk`
    end
    if new_c == 0 then
      if line_1based == h.new_start or line_1based == (h.new_start + 1) then
        return idx
      end
    elseif line_1based >= h.new_start and line_1based < (h.new_start + new_c) then
      return idx
    end
  end
  return nil
end

local function render_buffer_hunks(bufnr, hunks)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, ns_hunks, 0, -1)
  if not hunks or #hunks == 0 then
    return
  end

  local line_count = vim.api.nvim_buf_line_count(bufnr)
  local signs = state.config.signs
  local prio = state.config.sign_priority or 20

  for i = 1, #hunks do
    local h = hunks[i]
    if type(h.lines) == "table" and #h.lines > 0 and type(h.lines[1]) == "table" and h.lines[1].tag then
      -- Structured `DiffHunkLine { tag = ' '|'-'|'+', text }` from `wot_workstation::scm_server`.
      local cur_new_row = math.max(0, (h.new_start or 1) - 1)
      local idx_line = 1
      while idx_line <= #h.lines do
        local dl = h.lines[idx_line]
        if dl.tag == " " then
          cur_new_row = cur_new_row + 1
          idx_line = idx_line + 1
        else
          local del_run = 0
          local add_run = 0
          while idx_line <= #h.lines and h.lines[idx_line].tag ~= " " do
            if h.lines[idx_line].tag == "-" then
              del_run = del_run + 1
            elseif h.lines[idx_line].tag == "+" then
              add_run = add_run + 1
            end
            idx_line = idx_line + 1
          end
          if add_run == 0 and del_run > 0 then
            local row = math.max(0, math.min(line_count - 1, cur_new_row))
            vim.api.nvim_buf_set_extmark(bufnr, ns_hunks, row, 0, {
              sign_text = signs.delete.text,
              sign_hl_group = signs.delete.hl,
              priority = prio,
            })
          else
            for off = 0, add_run - 1 do
              local row = cur_new_row + off
              if row >= 0 and row < line_count then
                local cfg_sign = (del_run > 0 and off < del_run) and signs.change or signs.add
                vim.api.nvim_buf_set_extmark(bufnr, ns_hunks, row, 0, {
                  sign_text = cfg_sign.text,
                  sign_hl_group = cfg_sign.hl,
                  priority = prio,
                })
              end
            end
            cur_new_row = cur_new_row + add_run
          end
        end
      end
    else
      local old_c, new_c = hunk_counts(h)
      if new_c == 0 then
        local row = math.max(0, math.min(line_count - 1, (h.new_start or 1) - 1))
        vim.api.nvim_buf_set_extmark(bufnr, ns_hunks, row, 0, {
          sign_text = signs.delete.text,
          sign_hl_group = signs.delete.hl,
          priority = prio,
        })
      elseif old_c == 0 then
        local start_row = math.max(0, (h.new_start or 1) - 1)
        local end_row = math.min(line_count - 1, start_row + new_c - 1)
        for row = start_row, end_row do
          vim.api.nvim_buf_set_extmark(bufnr, ns_hunks, row, 0, {
            sign_text = signs.add.text,
            sign_hl_group = signs.add.hl,
            priority = prio,
          })
        end
      else
        local start_row = math.max(0, (h.new_start or 1) - 1)
        local end_row = math.min(line_count - 1, start_row + new_c - 1)
        for row = start_row, end_row do
          local offset = row - start_row
          local cfg_sign = offset < old_c and signs.change or signs.add
          vim.api.nvim_buf_set_extmark(bufnr, ns_hunks, row, 0, {
            sign_text = cfg_sign.text,
            sign_hl_group = cfg_sign.hl,
            priority = prio,
          })
        end
      end
    end
  end
end

function M.refresh_buffer(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  if vim.bo[bufnr].buftype ~= "" then
    return
  end
  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  if buf_name == "" then
    return
  end
  local ws_root = M.find_workspace_root(buf_name)
  local rel_path = relative_posix_path(ws_root, buf_name)
  if not rel_path then
    return
  end

  M.request("scm_hunk_diff", { ws_root = ws_root, path = rel_path }, function(err, data)
    if err or not data then
      return
    end
    render_buffer_hunks(bufnr, data.hunks or {})
  end)
end

function M.revert_hunk()
  local bufnr = vim.api.nvim_get_current_buf()
  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  if buf_name == "" or vim.bo[bufnr].buftype ~= "" then
    vim.notify("Wot: active buffer is not a workspace file", vim.log.levels.WARN)
    return
  end
  local ws_root = M.find_workspace_root(buf_name)
  local rel_path = relative_posix_path(ws_root, buf_name)
  if not rel_path then
    vim.notify("Wot: file is outside workspace root " .. ws_root, vim.log.levels.WARN)
    return
  end
  local cursor_line = vim.api.nvim_win_get_cursor(0)[1]

  M.request("scm_hunk_diff", { ws_root = ws_root, path = rel_path }, function(err, data)
    if err then
      vim.notify("Wot: " .. err, vim.log.levels.ERROR)
      return
    end
    local hunk_idx = M.find_hunk_at_line(data and data.hunks or {}, cursor_line)
    if hunk_idx == nil then
      vim.notify("Wot: no modified hunk at line " .. tostring(cursor_line), vim.log.levels.INFO)
      return
    end
    M.request(
      "scm_revert_hunk",
      { ws_root = ws_root, path = rel_path, hunk_idx = hunk_idx },
      function(rev_err, _)
        if rev_err then
          vim.notify("Wot: failed to revert hunk — " .. rev_err, vim.log.levels.ERROR)
          return
        end
        state.blame_cache[bufnr] = nil
        if vim.api.nvim_buf_is_valid(bufnr) then
          vim.api.nvim_buf_call(bufnr, function()
            vim.cmd("silent! checktime")
            if not vim.bo[bufnr].modified then
              vim.cmd("silent! edit")
            end
          end)
        end
        M.refresh_buffer(bufnr)
        M.refresh_status(ws_root, false)
        vim.notify(
          string.format("Wot: reverted hunk #%d in %s", hunk_idx, rel_path),
          vim.log.levels.INFO
        )
      end
    )
  end)
end

-- ── Inline Blame Virtual Text ───────────────────────────────────────────────

local function format_blame_entry(entry)
  local by = entry.by or "unknown"
  local origin
  if type(entry.main_seq) == "number" then
    origin = string.format("main@%d", entry.main_seq)
  elseif entry.change_prefix and entry.change_prefix ~= "" then
    origin = entry.change_prefix
  elseif entry.rev and entry.rev ~= "" then
    origin = entry.rev:sub(1, 15)
  else
    origin = "working"
  end
  local summary = entry.summary or entry.desc
  if summary and summary ~= "" then
    return string.format("  %s · %s — %s", by, origin, summary)
  end
  return string.format("  %s · %s", by, origin)
end

local function draw_blame_extmark(bufnr, line_1based, by_line)
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, ns_blame, 0, -1)
  if not state.blame_enabled then
    return
  end
  local entry = by_line[line_1based]
  if not entry then
    return
  end
  local max_line = vim.api.nvim_buf_line_count(bufnr)
  local row = math.max(0, math.min(max_line - 1, line_1based - 1))
  vim.api.nvim_buf_set_extmark(bufnr, ns_blame, row, 0, {
    virt_text = { { format_blame_entry(entry), "WotBlameVirtText" } },
    virt_text_pos = "eol",
    hl_mode = "combine",
  })
end

function M.update_blame(bufnr)
  bufnr = bufnr or vim.api.nvim_get_current_buf()
  if not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end
  vim.api.nvim_buf_clear_namespace(bufnr, ns_blame, 0, -1)
  if not state.blame_enabled or vim.bo[bufnr].buftype ~= "" then
    return
  end
  local buf_name = vim.api.nvim_buf_get_name(bufnr)
  if buf_name == "" then
    return
  end
  local ws_root = M.find_workspace_root(buf_name)
  local rel_path = relative_posix_path(ws_root, buf_name)
  if not rel_path then
    return
  end

  local tick = vim.api.nvim_buf_get_changedtick(bufnr)
  local line_1based = 1
  if vim.api.nvim_get_current_buf() == bufnr then
    line_1based = vim.api.nvim_win_get_cursor(0)[1]
  end

  local cached = state.blame_cache[bufnr]
  if cached and cached.tick == tick and cached.path == rel_path then
    draw_blame_extmark(bufnr, line_1based, cached.by_line)
    return
  end

  M.request("scm_blame", { ws_root = ws_root, path = rel_path }, function(err, data)
    if err or not data or not vim.api.nvim_buf_is_valid(bufnr) then
      return
    end
    local by_line = {}
    local lines = data.lines
    if type(lines) ~= "table" and type(data) == "table" and data[1] ~= nil then
      lines = data
    end
    lines = lines or {}
    for i = 1, #lines do
      local item = lines[i]
      local lno = item.line_no or item.line or i
      by_line[lno] = item
    end
    state.blame_cache[bufnr] = {
      tick = tick,
      path = rel_path,
      by_line = by_line,
    }
    local cur_line = line_1based
    if vim.api.nvim_get_current_buf() == bufnr then
      cur_line = vim.api.nvim_win_get_cursor(0)[1]
    end
    draw_blame_extmark(bufnr, cur_line, by_line)
  end)
end

function M.toggle_blame()
  state.blame_enabled = not state.blame_enabled
  M.update_blame(vim.api.nvim_get_current_buf())
end

-- ── `wot_radar` Collision Warnings & Status Buffer (`<leader>ws`) ───────────

local function radar_paths_of(w)
  if type(w.paths) == "table" and #w.paths > 0 then
    return w.paths
  end
  if w.path and w.path ~= "" then
    return { w.path }
  end
  return {}
end

local function notify_radar_warnings(warnings)
  if not state.config.radar_notify or not warnings then
    return
  end
  for i = 1, #warnings do
    local w = warnings[i]
    local who = w.principal or w.by or w.owner or w.user or "peer"
    local cid = w.prefix or w.change_prefix or w.change_id or "change"
    local rpaths = radar_paths_of(w)
    for j = 1, #rpaths do
      local p = rpaths[j]
      local key = string.format("%s::%s::%s", p, who, cid)
      if not state.seen_radar[key] then
        state.seen_radar[key] = true
        local msg = w.message
          or string.format("wot_radar: %s is concurrently editing '%s' in %s", who, p, cid)
        vim.notify(msg, vim.log.levels.WARN, { title = "Wot Radar" })
      end
    end
  end
end

local function op_badge(op)
  if op == "add" then
    return "A"
  elseif op == "del" then
    return "D"
  elseif op == "rename" then
    return "R"
  elseif op == "mode" then
    return "X"
  end
  return "M"
end

local function render_status_buffer(ws_root, status)
  local bufnr = state.status_bufnr
  if not bufnr or not vim.api.nvim_buf_is_valid(bufnr) then
    return
  end

  local change_lbl = status.change_prefix
    or (status.change_id and status.change_id:sub(1, 8))
    or "working"
  local main_lbl = type(status.main_seq) == "number"
      and string.format("main@%d", status.main_seq)
    or "main"
  local desc = (status.description and status.description ~= "")
      and status.description
    or "(no description)"

  local lines = {
    string.format("Wot Workspace: %s", ws_root),
    string.format("@ %s | %s — %s", change_lbl, main_lbl, desc),
    "Keys: <CR> open file | r refresh | q close",
    "",
  }
  local line_paths = {}

  local conflicts = status.conflicts or {}
  if #conflicts > 0 then
    table.insert(lines, string.format("Conflicts (%d) [your change / base / incoming]:", #conflicts))
    for i = 1, #conflicts do
      local c = conflicts[i]
      local p = type(c) == "string" and c or c.path
      table.insert(lines, string.format("  [!] %s", p))
      line_paths[#lines] = join_path(ws_root, p)
    end
    table.insert(lines, "")
  end

  local changed = status.changed or {}
  table.insert(lines, string.format("Changed (%d):", #changed))
  if #changed == 0 then
    table.insert(lines, "  (working copy clean)")
  else
    for i = 1, #changed do
      local item = changed[i]
      local p = type(item) == "string" and item or item.path
      local op = type(item) == "string" and "mod" or (item.op or "mod")
      local suffix = (type(item) == "table" and item.old_path)
          and (" <- " .. item.old_path)
        or ""
      table.insert(lines, string.format("  [%s] %s%s", op_badge(op), p, suffix))
      line_paths[#lines] = join_path(ws_root, p)
    end
  end
  table.insert(lines, "")

  local untracked = status.untracked or {}
  if #untracked > 0 then
    table.insert(lines, string.format("Untracked (%d):", #untracked))
    for i = 1, #untracked do
      local u = untracked[i]
      local p = type(u) == "string" and u or u.path
      table.insert(lines, string.format("  [?] %s", p))
      line_paths[#lines] = join_path(ws_root, p)
    end
    table.insert(lines, "")
  end

  local radar = status.radar or status.radar_warnings or {}
  if #radar > 0 then
    table.insert(lines, string.format("Radar Collisions (%d):", #radar))
    for i = 1, #radar do
      local w = radar[i]
      local who = w.principal or w.by or w.owner or w.user or "peer"
      local cid = w.prefix or w.change_prefix or w.change_id or "change"
      local rpaths = radar_paths_of(w)
      for j = 1, #rpaths do
        local p = rpaths[j]
        table.insert(lines, string.format("  [~] %s (%s in %s)", p, who, cid))
        line_paths[#lines] = join_path(ws_root, p)
      end
    end
  end

  state.status_line_paths = line_paths
  vim.bo[bufnr].modifiable = true
  vim.api.nvim_buf_set_lines(bufnr, 0, -1, false, lines)
  vim.bo[bufnr].modifiable = false
end

function M.refresh_status(ws_root, notify_on_error)
  ws_root = ws_root or M.find_workspace_root(vim.api.nvim_buf_get_name(0))
  M.request("scm_status", { ws_root = ws_root }, function(err, data)
    if err then
      if notify_on_error then
        vim.notify("Wot: " .. err, vim.log.levels.ERROR)
      end
      return
    end
    state.last_status = data or {}
    local radar = state.last_status.radar or state.last_status.radar_warnings or {}
    notify_radar_warnings(radar)
    if state.status_bufnr and vim.api.nvim_buf_is_valid(state.status_bufnr) then
      render_status_buffer(ws_root, state.last_status)
    end
  end)
end

function M.open_status()
  local ws_root = M.find_workspace_root(vim.api.nvim_buf_get_name(0))
  local bufnr = state.status_bufnr
  if not bufnr or not vim.api.nvim_buf_is_valid(bufnr) then
    bufnr = vim.api.nvim_create_buf(false, true)
    state.status_bufnr = bufnr
    vim.api.nvim_buf_set_name(bufnr, "wot://status")
    vim.bo[bufnr].buftype = "nofile"
    vim.bo[bufnr].bufhidden = "wipe"
    vim.bo[bufnr].swapfile = false
    vim.bo[bufnr].filetype = "wotstatus"

    vim.keymap.set("n", "q", function()
      local win = vim.fn.bufwinid(bufnr)
      if win ~= -1 then
        vim.api.nvim_win_close(win, true)
      end
    end, { buffer = bufnr, silent = true, desc = "Close Wot status" })

    vim.keymap.set("n", "r", function()
      M.refresh_status(ws_root, true)
    end, { buffer = bufnr, silent = true, desc = "Refresh Wot status" })

    vim.keymap.set("n", "<CR>", function()
      local lno = vim.api.nvim_win_get_cursor(0)[1]
      local target = state.status_line_paths[lno]
      if target then
        local win = vim.fn.bufwinid(bufnr)
        if win ~= -1 and #vim.api.nvim_list_wins() > 1 then
          vim.api.nvim_win_close(win, true)
        end
        vim.cmd("edit " .. vim.fn.fnameescape(target))
      end
    end, { buffer = bufnr, silent = true, desc = "Open file from Wot status" })
  end

  local existing_win = vim.fn.bufwinid(bufnr)
  if existing_win ~= -1 then
    vim.api.nvim_set_current_win(existing_win)
  else
    vim.cmd("botright 14split")
    vim.api.nvim_win_set_buf(0, bufnr)
  end

  if state.last_status then
    render_status_buffer(ws_root, state.last_status)
  end
  M.refresh_status(ws_root, true)
end

--- Statusline component (`"@ kmpq | main@17"`), suitable for native `statusline` or `lualine`.
function M.statusline()
  local st = state.last_status
  if not st then
    return ""
  end
  local cid = st.change_prefix or (st.change_id and st.change_id:sub(1, 8)) or "working"
  local main_lbl = type(st.main_seq) == "number" and string.format("main@%d", st.main_seq) or "main"
  return string.format("@ %s | %s", cid, main_lbl)
end

-- ── Plugin Setup, Highlights, Keymaps, Commands & Poll Timer ────────────────

local function define_highlights()
  vim.api.nvim_set_hl(0, "WotSignAdd", { link = "DiffAdd", default = true })
  vim.api.nvim_set_hl(0, "WotSignChange", { link = "DiffChange", default = true })
  vim.api.nvim_set_hl(0, "WotSignDelete", { link = "DiffDelete", default = true })
  vim.api.nvim_set_hl(0, "WotBlameVirtText", { link = "Comment", default = true })
end

local function start_poll_timer()
  if state.timer then
    state.timer:stop()
    if not state.timer:is_closing() then
      state.timer:close()
    end
    state.timer = nil
  end
  local interval = state.config.poll_interval_ms or 0
  if interval <= 0 then
    return
  end
  local timer = uv.new_timer()
  if not timer then
    return
  end
  state.timer = timer
  timer:start(interval, interval, function()
    vim.schedule(function()
      M.refresh_status(nil, false)
    end)
  end)
end

function M.setup(opts)
  state.config = vim.tbl_deep_extend("force", vim.deepcopy(default_config), opts or {})
  state.blame_enabled = state.config.inline_blame ~= false

  define_highlights()

  local group = vim.api.nvim_create_augroup("WotScm", { clear = true })
  vim.api.nvim_create_autocmd({ "BufEnter", "BufWritePost", "FocusGained" }, {
    group = group,
    callback = function(ev)
      M.refresh_buffer(ev.buf)
      M.update_blame(ev.buf)
      M.refresh_status(nil, false)
    end,
  })
  vim.api.nvim_create_autocmd({ "CursorMoved", "CursorHold" }, {
    group = group,
    callback = function(ev)
      M.update_blame(ev.buf)
    end,
  })
  vim.api.nvim_create_autocmd("ColorScheme", {
    group = group,
    callback = define_highlights,
  })
  vim.api.nvim_create_autocmd("VimLeavePre", {
    group = group,
    callback = function()
      if state.timer then
        state.timer:stop()
        if not state.timer:is_closing() then
          state.timer:close()
        end
        state.timer = nil
      end
    end,
  })

  if not state.initialized then
    vim.api.nvim_create_user_command("WotStatus", function()
      M.open_status()
    end, { desc = "Open Wot workspace status buffer" })

    vim.api.nvim_create_user_command("WotRevertHunk", function()
      M.revert_hunk()
    end, { desc = "Revert Wot diff hunk under cursor" })

    vim.api.nvim_create_user_command("WotToggleBlame", function()
      M.toggle_blame()
    end, { desc = "Toggle Wot inline blame virtual text" })

    vim.api.nvim_create_user_command("WotRefresh", function()
      M.refresh_buffer(vim.api.nvim_get_current_buf())
      M.update_blame(vim.api.nvim_get_current_buf())
      M.refresh_status(nil, true)
    end, { desc = "Refresh Wot hunks, blame, and radar status" })

    state.initialized = true
  end

  local maps = state.config.mappings
  if maps and maps.enabled then
    if maps.revert_hunk and maps.revert_hunk ~= "" then
      vim.keymap.set("n", maps.revert_hunk, function()
        M.revert_hunk()
      end, { silent = true, desc = "Wot: Revert hunk under cursor" })
    end
    if maps.status and maps.status ~= "" then
      vim.keymap.set("n", maps.status, function()
        M.open_status()
      end, { silent = true, desc = "Wot: Open workspace status" })
    end
    if maps.toggle_blame and maps.toggle_blame ~= "" then
      vim.keymap.set("n", maps.toggle_blame, function()
        M.toggle_blame()
      end, { silent = true, desc = "Wot: Toggle inline line blame" })
    end
  end

  start_poll_timer()
  M.refresh_buffer(vim.api.nvim_get_current_buf())
  M.update_blame(vim.api.nvim_get_current_buf())
  M.refresh_status(nil, false)
  return M
end

return M
