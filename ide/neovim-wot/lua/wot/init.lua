-- Native Neovim Source Control integration for Project Wot (`ide/neovim-wot/lua/wot/init.lua`).
--
-- Connects to `wot _daemon`'s local `scm-server` (`<ws_root>/.wot-ws/scm.sock` in `--plain`
-- workspaces, `~/.local/state/wot/scm.sock` or short runtime socket on Linux/macOS, or
-- `\\.\pipe\wot-scm-<user>[-<hash>]` on Windows) over `vim.uv.new_pipe(false)` authenticated by
-- `daemon.cookie` using 8-byte binary length-prefixed JSON frames exclusively — providing
-- signcolumn/extmark gutter hunks (`+`, `~`, `-`), inline blame virtual text, dirty-buffer-safe
-- `<leader>wr` hunk revert, `<leader>ws` interactive status buffer, and `vim.notify` `wot_radar`
-- collision warnings with zero `.git` dependency.

local M = {}

local uv = vim.uv or vim.loop

local WIRE_VERSION = 1
local MAX_CONTROL_FRAME = 4 * 1024 * 1024
local ERLANG_ETF_MAGIC = 131
local MAX_SAFE_UNIX_SOCK_BYTES = 96

local ns_hunks = vim.api.nvim_create_namespace("wot_scm_hunks")
local ns_blame = vim.api.nvim_create_namespace("wot_scm_blame")

local req_counter = 0

local default_config = {
  socket_path = nil,
  cookie_path = nil,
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

-- ── 32-Bit Unsigned Bitwise & BLAKE3 Digest (Lua 5.1 / LuaJIT Compatible) ───

local MOD32 = 4294967296
local ok_bit, bit_lib = pcall(require, "bit")

local bxor32
local bor32
local lshift32
local rshift32
local rotr32

if ok_bit and type(bit_lib) == "table" then
  local band = bit_lib.band
  local bor = bit_lib.bor
  local bxor = bit_lib.bxor
  local lshift = bit_lib.lshift
  local rshift = bit_lib.rshift
  local ror = bit_lib.ror

  local function to_u32(x)
    return x % MOD32
  end

  bxor32 = function(a, b)
    return to_u32(bxor(a, b))
  end
  bor32 = function(a, b)
    return to_u32(bor(a, b))
  end
  lshift32 = function(a, n)
    return to_u32(lshift(a, n))
  end
  rshift32 = function(a, n)
    return to_u32(rshift(a, n))
  end
  rotr32 = function(a, n)
    if ror then
      return to_u32(ror(a, n))
    end
    return to_u32(bor(rshift(a, n), lshift(band(a, MOD32 - 1), 32 - n)))
  end
else
  bxor32 = function(a, b)
    a = a % MOD32
    b = b % MOD32
    local res = 0
    local bit_val = 1
    while a > 0 or b > 0 do
      local a_bit = a % 2
      local b_bit = b % 2
      if a_bit ~= b_bit then
        res = res + bit_val
      end
      a = (a - a_bit) / 2
      b = (b - b_bit) / 2
      bit_val = bit_val * 2
    end
    return res
  end

  bor32 = function(a, b)
    a = a % MOD32
    b = b % MOD32
    local res = 0
    local bit_val = 1
    while a > 0 or b > 0 do
      local a_bit = a % 2
      local b_bit = b % 2
      if a_bit == 1 or b_bit == 1 then
        res = res + bit_val
      end
      a = (a - a_bit) / 2
      b = (b - b_bit) / 2
      bit_val = bit_val * 2
    end
    return res
  end

  lshift32 = function(a, n)
    return ((a % MOD32) * (2 ^ n)) % MOD32
  end

  rshift32 = function(a, n)
    return math.floor((a % MOD32) / (2 ^ n))
  end

  rotr32 = function(a, n)
    a = a % MOD32
    local right = math.floor(a / (2 ^ n))
    local left = (a * (2 ^ (32 - n))) % MOD32
    return (right + left) % MOD32
  end
end

local BLAKE3_IV = {
  1779033703, -- 0x6a09e667
  3144134277, -- 0xbb67ae85
  1013904242, -- 0x3c6ef372
  2773480762, -- 0xa54ff53a
  1359893119, -- 0x510e527f
  2600822924, -- 0x9b05688c
  528734635, -- 0x1f83d9ab
  1541459225, -- 0x5be0cd19
}

local BLAKE3_CHUNK_START = 1
local BLAKE3_CHUNK_END = 2
local BLAKE3_PARENT = 4
local BLAKE3_ROOT = 8

-- 1-based permutation indices matching `[2,6,3,10,7,0,4,13,1,11,12,5,9,14,15,8] + 1`
local BLAKE3_MSG_PERM = { 3, 7, 4, 11, 8, 1, 5, 14, 2, 12, 13, 6, 10, 15, 16, 9 }

local function blake3_g(s, a, b, c, d, mx, my)
  s[a] = (s[a] + s[b] + mx) % MOD32
  s[d] = rotr32(bxor32(s[d], s[a]), 16)
  s[c] = (s[c] + s[d]) % MOD32
  s[b] = rotr32(bxor32(s[b], s[c]), 12)
  s[a] = (s[a] + s[b] + my) % MOD32
  s[d] = rotr32(bxor32(s[d], s[a]), 8)
  s[c] = (s[c] + s[d]) % MOD32
  s[b] = rotr32(bxor32(s[b], s[c]), 7)
end

local function blake3_compress(cv, block_words, counter_lo, counter_hi, block_len, flags)
  local s = {
    cv[1],
    cv[2],
    cv[3],
    cv[4],
    cv[5],
    cv[6],
    cv[7],
    cv[8],
    BLAKE3_IV[1],
    BLAKE3_IV[2],
    BLAKE3_IV[3],
    BLAKE3_IV[4],
    counter_lo % MOD32,
    counter_hi % MOD32,
    block_len % MOD32,
    flags % MOD32,
  }
  local m = {}
  for i = 1, 16 do
    m[i] = block_words[i]
  end
  for r = 1, 7 do
    blake3_g(s, 1, 5, 9, 13, m[1], m[2])
    blake3_g(s, 2, 6, 10, 14, m[3], m[4])
    blake3_g(s, 3, 7, 11, 15, m[5], m[6])
    blake3_g(s, 4, 8, 12, 16, m[7], m[8])
    blake3_g(s, 1, 6, 11, 16, m[9], m[10])
    blake3_g(s, 2, 7, 12, 13, m[11], m[12])
    blake3_g(s, 3, 8, 9, 14, m[13], m[14])
    blake3_g(s, 4, 5, 10, 15, m[15], m[16])
    if r < 7 then
      local nxt = {}
      for i = 1, 16 do
        nxt[i] = m[BLAKE3_MSG_PERM[i]]
      end
      m = nxt
    end
  end
  local out = {}
  for i = 1, 8 do
    out[i] = bxor32(s[i], s[i + 8])
  end
  return out
end

local function blake3_block_words(str, start_1based, len)
  local bytes = {}
  for i = 1, 64 do
    if i <= len then
      bytes[i] = string.byte(str, start_1based + i - 1) or 0
    else
      bytes[i] = 0
    end
  end
  local w = {}
  for i = 0, 15 do
    local o = i * 4
    w[i + 1] = bor32(
      bor32(bytes[o + 1], lshift32(bytes[o + 2], 8)),
      bor32(lshift32(bytes[o + 3], 16), lshift32(bytes[o + 4], 24))
    )
  end
  return w
end

local function blake3_parent_block(left, right)
  local w = {}
  for i = 1, 8 do
    w[i] = left[i]
    w[i + 8] = right[i]
  end
  return w
end

local function blake3_words_to_hex(words)
  local parts = {}
  for i = 1, 8 do
    local w = words[i]
    local b0 = w % 256
    local b1 = rshift32(w, 8) % 256
    local b2 = rshift32(w, 16) % 256
    local b3 = rshift32(w, 24) % 256
    parts[#parts + 1] = string.format("%02x%02x%02x%02x", b0, b1, b2, b3)
  end
  return table.concat(parts)
end

local function copy_iv()
  return {
    BLAKE3_IV[1],
    BLAKE3_IV[2],
    BLAKE3_IV[3],
    BLAKE3_IV[4],
    BLAKE3_IV[5],
    BLAKE3_IV[6],
    BLAKE3_IV[7],
    BLAKE3_IV[8],
  }
end

function M.blake3_hex(str)
  str = str or ""
  local total_len = #str
  local total_chunks = math.max(1, math.ceil(total_len / 1024))

  if total_chunks == 1 then
    local cv = copy_iv()
    local num_blocks = math.max(1, math.ceil(total_len / 64))
    for b = 0, num_blocks - 1 do
      local b_start = b * 64
      local b_len = math.min(64, math.max(0, total_len - b_start))
      local flags = 0
      if b == 0 then
        flags = bor32(flags, BLAKE3_CHUNK_START)
      end
      if b == num_blocks - 1 then
        flags = bor32(flags, bor32(BLAKE3_CHUNK_END, BLAKE3_ROOT))
      end
      cv = blake3_compress(cv, blake3_block_words(str, b_start + 1, b_len), 0, 0, b_len, flags)
    end
    return blake3_words_to_hex(cv)
  end

  local stack = {}
  for chunk_idx = 0, total_chunks - 1 do
    local chunk_start = chunk_idx * 1024
    local chunk_bytes = math.min(1024, math.max(0, total_len - chunk_start))
    local cv = copy_iv()
    local num_blocks = math.max(1, math.ceil(chunk_bytes / 64))
    local c_lo = chunk_idx % MOD32
    local c_hi = math.floor(chunk_idx / MOD32) % MOD32
    for b = 0, num_blocks - 1 do
      local b_start = chunk_start + b * 64
      local b_len = math.min(64, math.max(0, chunk_start + chunk_bytes - b_start))
      local flags = 0
      if b == 0 then
        flags = bor32(flags, BLAKE3_CHUNK_START)
      end
      if b == num_blocks - 1 then
        flags = bor32(flags, BLAKE3_CHUNK_END)
      end
      cv = blake3_compress(cv, blake3_block_words(str, b_start + 1, b_len), c_lo, c_hi, b_len, flags)
    end

    local total_so_far = chunk_idx + 1
    while (total_so_far % 2) == 0 do
      if chunk_idx == (total_chunks - 1) and #stack == 1 then
        break
      end
      local left = table.remove(stack)
      cv = blake3_compress(BLAKE3_IV, blake3_parent_block(left, cv), 0, 0, 64, BLAKE3_PARENT)
      total_so_far = math.floor(total_so_far / 2)
    end
    stack[#stack + 1] = cv
  end

  while #stack > 2 do
    local right = table.remove(stack)
    local left = table.remove(stack)
    stack[#stack + 1] = blake3_compress(BLAKE3_IV, blake3_parent_block(left, right), 0, 0, 64, BLAKE3_PARENT)
  end
  local right = table.remove(stack)
  local left = table.remove(stack)
  local root = blake3_compress(
    BLAKE3_IV,
    blake3_parent_block(left, right),
    0,
    0,
    64,
    bor32(BLAKE3_PARENT, BLAKE3_ROOT)
  )
  return blake3_words_to_hex(root)
end

-- ── Minimal Section-Aware TOML String Reader (`workstation.toml` / `workspace.toml`) ──

local function trim_str(s)
  return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function strip_toml_comment(line)
  local in_double = false
  local in_single = false
  local escaped = false
  for i = 1, #line do
    local ch = line:sub(i, i)
    if in_double then
      if escaped then
        escaped = false
      elseif ch == "\\" then
        escaped = true
      elseif ch == '"' then
        in_double = false
      end
    elseif in_single then
      if ch == "'" then
        in_single = false
      end
    elseif ch == '"' then
      in_double = true
    elseif ch == "'" then
      in_single = true
    elseif ch == "#" then
      return line:sub(1, i - 1)
    end
  end
  return line
end

local function parse_toml_string_val(raw)
  if #raw >= 2 and raw:sub(1, 1) == "'" and raw:sub(-1) == "'" then
    return raw:sub(2, -2)
  end
  if #raw >= 2 and raw:sub(1, 1) == '"' and raw:sub(-1) == '"' then
    local inner = raw:sub(2, -2)
    local out = {}
    local i = 1
    while i <= #inner do
      local ch = inner:sub(i, i)
      if ch == "\\" and i < #inner then
        local nxt = inner:sub(i + 1, i + 1)
        i = i + 2
        if nxt == "\\" then
          out[#out + 1] = "\\"
        elseif nxt == '"' then
          out[#out + 1] = '"'
        elseif nxt == "n" then
          out[#out + 1] = "\n"
        elseif nxt == "r" then
          out[#out + 1] = "\r"
        elseif nxt == "t" then
          out[#out + 1] = "\t"
        else
          out[#out + 1] = nxt
        end
      else
        out[#out + 1] = ch
        i = i + 1
      end
    end
    return table.concat(out)
  end
  return nil
end

function M.parse_simple_toml(raw)
  local out = { [""] = {} }
  if not raw or raw == "" then
    return out
  end
  local section = ""
  for raw_line in (raw .. "\n"):gmatch("(.-)\r?\n") do
    local line = trim_str(strip_toml_comment(raw_line))
    if line ~= "" then
      if line:sub(1, 1) == "[" and line:sub(-1) == "]" then
        section = trim_str(line:sub(2, -2))
        if not out[section] then
          out[section] = {}
        end
      else
        local eq = line:find("=", 1, true)
        if eq and eq > 1 then
          local key = trim_str(line:sub(1, eq - 1))
          local val_raw = trim_str(line:sub(eq + 1))
          local val = parse_toml_string_val(val_raw)
          if key ~= "" and val ~= nil then
            if not out[section] then
              out[section] = {}
            end
            out[section][key] = val
          end
        end
      end
    end
  end
  return out
end

-- ── Platform, `--plain` Workspace, Socket/Pipe & `daemon.cookie` Discovery ──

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

local function parent_dir(p)
  if not p or p == "" then
    return p
  end
  local trimmed = p:gsub("[/\\]+$", "")
  local idx = trimmed:match("^.*()[/\\]")
  if not idx then
    return "."
  end
  if idx == 1 then
    return trimmed:sub(1, 1)
  end
  local head = trimmed:sub(1, idx - 1)
  if head:match("^[A-Za-z]:$") then
    return head .. "\\"
  end
  return head
end

local function is_abs_path(p)
  if not p or p == "" then
    return false
  end
  return p:sub(1, 1) == "/" or p:match("^[A-Za-z]:[/\\]") ~= nil or p:sub(1, 2) == "\\\\"
end

local function file_exists(p)
  if not p or p == "" then
    return false
  end
  local st = uv.fs_stat(p)
  return st ~= nil
end

local function lstat_safe(p)
  if not p or p == "" then
    return nil
  end
  if uv.fs_lstat then
    return uv.fs_lstat(p)
  end
  return uv.fs_stat(p)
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
  local trimmed = trim_str(data)
  if trimmed == "" then
    return nil
  end
  return trimmed
end

local function home_dir()
  local env_home = vim.env.HOME or vim.env.USERPROFILE
  if env_home and env_home ~= "" then
    return env_home
  end
  return uv.os_homedir() or ""
end

local function expand_user_path(raw)
  if not raw or raw == "" then
    return raw
  end
  if raw:sub(1, 2) == "~/" or raw:sub(1, 2) == "~\\" then
    return join_path(home_dir(), raw:sub(3))
  end
  local la_rest = raw:match("^%%LOCALAPPDATA%%[/\\](.*)$")
  if la_rest and vim.env.LOCALAPPDATA and vim.env.LOCALAPPDATA ~= "" then
    return join_path(vim.env.LOCALAPPDATA, la_rest)
  end
  local ad_rest = raw:match("^%%APPDATA%%[/\\](.*)$")
  if ad_rest and vim.env.APPDATA and vim.env.APPDATA ~= "" then
    return join_path(vim.env.APPDATA, ad_rest)
  end
  local up_rest = raw:match("^%%USERPROFILE%%[/\\](.*)$")
  if up_rest and vim.env.USERPROFILE and vim.env.USERPROFILE ~= "" then
    return join_path(vim.env.USERPROFILE, up_rest)
  end
  return raw
end

function M.resolve_workstation_config_path()
  local explicit = vim.env.WOT_CONFIG
  if explicit and explicit ~= "" then
    return explicit
  end
  local home = home_dir()
  if is_windows() then
    if home ~= "" then
      local dot_cfg = join_path(home, ".config", "wot", "workstation.toml")
      if file_exists(dot_cfg) then
        return dot_cfg
      end
      if vim.env.APPDATA and vim.env.APPDATA ~= "" then
        return join_path(vim.env.APPDATA, "wot", "workstation.toml")
      end
      return dot_cfg
    end
    if vim.env.APPDATA and vim.env.APPDATA ~= "" then
      return join_path(vim.env.APPDATA, "wot", "workstation.toml")
    end
    return "workstation.toml"
  end
  if home ~= "" then
    return join_path(home, ".config", "wot", "workstation.toml")
  end
  return "workstation.toml"
end

local function load_workstation_toml()
  local cfg_path = M.resolve_workstation_config_path()
  local raw = read_trimmed_file(cfg_path)
  if not raw then
    return nil
  end
  return M.parse_simple_toml(raw)
end

function M.resolve_workstation_user_id()
  local env_uid = vim.env.WOT_USER_ID
  if env_uid and env_uid ~= "" then
    return trim_str(env_uid)
  end
  local parsed = load_workstation_toml()
  local cfg_uid = parsed and parsed["user"] and parsed["user"]["user_id"]
  if cfg_uid and trim_str(cfg_uid) ~= "" then
    return trim_str(cfg_uid)
  end
  return "user"
end

function M.resolve_plain_workspace_state_dir(ws_root)
  if not ws_root or ws_root == "" then
    return nil
  end
  local sentinel = join_path(ws_root, ".wot-ws")
  local st = lstat_safe(sentinel)
  if not st or st.type == "link" or st.type ~= "directory" then
    return nil
  end

  local marker_path = join_path(sentinel, "workspace.toml")
  local mst = lstat_safe(marker_path)
  if mst and mst.type ~= "link" then
    local raw = read_trimmed_file(marker_path)
    if raw then
      local parsed = M.parse_simple_toml(raw)
      local root_tbl = parsed[""] or {}
      local mode = root_tbl["mode"]
      local raw_store = root_tbl["local_store_dir"]
      if raw_store then
        raw_store = trim_str(raw_store)
      end
      if mode == "plain" then
        if raw_store and raw_store ~= "" then
          local resolved_store = is_abs_path(raw_store) and raw_store or join_path(ws_root, raw_store)
          return parent_dir(resolved_store)
        end
        return sentinel
      end
      if raw_store and raw_store ~= "" then
        local resolved_store = is_abs_path(raw_store) and raw_store or join_path(ws_root, raw_store)
        return parent_dir(resolved_store)
      end
    end
  end

  if file_exists(join_path(sentinel, "daemon.cookie")) or file_exists(join_path(sentinel, "scm.sock")) then
    return sentinel
  end
  return nil
end

function M.resolve_state_dir(ws_root)
  if ws_root and ws_root ~= "" then
    local plain_dir = M.resolve_plain_workspace_state_dir(ws_root)
    if plain_dir then
      return plain_dir
    end
  end

  local store_override = vim.env.WOT_LOCAL_STORE_DIR
  if store_override and trim_str(store_override) ~= "" then
    return parent_dir(trim_str(store_override))
  end

  local explicit = vim.env.WOT_STATE_DIR
  if explicit and trim_str(explicit) ~= "" then
    return trim_str(explicit)
  end

  local parsed = load_workstation_toml()
  local cfg_store = parsed and parsed["workstation"] and parsed["workstation"]["local_store_dir"]
  if cfg_store and trim_str(cfg_store) ~= "" then
    return parent_dir(expand_user_path(trim_str(cfg_store)))
  end

  local home = home_dir()
  if is_windows() then
    local local_app = (vim.env.LOCALAPPDATA and vim.env.LOCALAPPDATA ~= "" and vim.env.LOCALAPPDATA)
      or join_path(home, "AppData", "Local")
    return join_path(local_app, "wot")
  end
  return join_path(home, ".local", "state", "wot")
end

local function normalize_windows_state_path(p)
  local stripped = p
  if stripped:sub(1, 4) == "\\\\?\\" then
    stripped = stripped:sub(5)
  end
  stripped = stripped:gsub("/", "\\"):gsub("\\+$", "")
  return stripped:lower()
end

local function windows_state_pipe_suffix(state_dir)
  local default_dir = nil
  if vim.env.LOCALAPPDATA and vim.env.LOCALAPPDATA ~= "" then
    default_dir = vim.env.LOCALAPPDATA .. "\\wot"
  elseif vim.env.USERPROFILE and vim.env.USERPROFILE ~= "" then
    default_dir = vim.env.USERPROFILE .. "\\AppData\\Local\\wot"
  end

  local norm_state = normalize_windows_state_path(state_dir)
  if default_dir and norm_state == normalize_windows_state_path(default_dir) then
    return ""
  end
  return "-" .. M.blake3_hex(norm_state):sub(1, 12)
end

local function canonical_state_dir_for_hash(state_dir)
  if uv.fs_realpath then
    local ok, real = pcall(uv.fs_realpath, state_dir)
    if ok and real and real ~= "" then
      return real
    end
    local pdir = parent_dir(state_dir)
    local base = state_dir:gsub("[/\\]+$", ""):match("([^/\\]+)$")
    if pdir and base and pdir ~= state_dir then
      local ok_p, real_p = pcall(uv.fs_realpath, pdir)
      if ok_p and real_p and real_p ~= "" then
        return join_path(real_p, base)
      end
    end
  end
  local abs = is_abs_path(state_dir) and state_dir or join_path(uv.cwd() or ".", state_dir)
  return vim.fs.normalize(abs)
end

local function unix_socket_path_for(state_dir, direct_name, short_prefix)
  local direct = join_path(state_dir, direct_name)
  local force_raw = vim.env.WOT_FORCE_RUNTIME_SOCK or ""
  local force_runtime = (force_raw == "1" or force_raw:lower() == "true")
  if not force_runtime and #direct <= MAX_SAFE_UNIX_SOCK_BYTES then
    return direct
  end

  local canon = canonical_state_dir_for_hash(state_dir)
  local hex = M.blake3_hex(canon)
  local sock_name = string.format("%s-%s.sock", short_prefix, hex:sub(1, 16))
  local uid = (uv.getuid and uv.getuid()) or 0

  local candidates = {}
  local xdg_rt = vim.env.XDG_RUNTIME_DIR
  if xdg_rt and xdg_rt ~= "" then
    table.insert(candidates, join_path(xdg_rt, "wot"))
  end
  local tmp_base = vim.env.TMPDIR or (uv.os_tmpdir and uv.os_tmpdir()) or "/tmp"
  table.insert(candidates, join_path(tmp_base, string.format("wot-%d", uid)))
  table.insert(candidates, string.format("/tmp/wot-%d", uid))

  for i = 1, #candidates do
    local cand = join_path(candidates[i], sock_name)
    if #cand <= MAX_SAFE_UNIX_SOCK_BYTES then
      return cand
    end
  end
  return join_path(string.format("/tmp/wot-%d", uid), sock_name)
end

function M.resolve_socket_path(ws_root)
  if state.config.socket_path and state.config.socket_path ~= "" then
    return state.config.socket_path
  end
  local sdir = M.resolve_state_dir(ws_root)
  if is_windows() then
    local raw_user = M.resolve_workstation_user_id()
    local user = raw_user:gsub("[^A-Za-z0-9_%-]", "_")
    if user == "" then
      user = "user"
    end
    local suffix = windows_state_pipe_suffix(sdir)
    return "\\\\.\\pipe\\wot-scm-" .. user .. suffix
  end
  return unix_socket_path_for(sdir, "scm.sock", "scm")
end

function M.read_cookie(ws_root)
  if state.config.cookie_path and state.config.cookie_path ~= "" then
    return read_trimmed_file(state.config.cookie_path)
  end
  local sdir = M.resolve_state_dir(ws_root)
  return read_trimmed_file(join_path(sdir, "daemon.cookie"))
end

--- Walk upward from `start_path` locating `.wot-ws` or `.wot` (never `.git`).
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

-- ── 8-Byte Binary Length-Prefixed JSON Wire Codec (Lua 5.1 / LuaJIT Safe) ───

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

function M.encode_wire_request(payload_tbl)
  local json_bytes = vim.json.encode(payload_tbl)
  local json_len = #json_bytes
  local frame_len = 4 + json_len
  if frame_len > MAX_CONTROL_FRAME then
    error(string.format("wot: frame length %d exceeds maximum %d", frame_len, MAX_CONTROL_FRAME))
  end
  return encode_u32_be(frame_len) .. encode_u32_be(json_len) .. json_bytes
end

--- Incremental binary frame decoder returning `(reply_tbl, remainder)` when complete, `(nil, buf)`
--- when waiting for more bytes, or throwing an error on ETF byte 131 / oversized frames.
function M.try_decode_wire_reply(buf)
  if not buf or #buf == 0 then
    return nil, buf
  end
  local first = string.byte(buf, 1)
  if first == ERLANG_ETF_MAGIC then
    error("wot: rejected Erlang External Term Format (byte 131)")
  end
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

-- ── Async `vim.uv.new_pipe(false)` Binary-Framed RPC Client ─────────────────

local function send_pipe_rpc(op, params, callback)
  local pipe = uv.new_pipe(false)
  if not pipe then
    vim.schedule(function()
      callback("wot: failed to allocate libuv pipe", nil)
    end)
    return
  end

  local ws_root = params and params.ws_root or nil
  local sock_path = M.resolve_socket_path(ws_root)
  local req_tbl = {
    v = WIRE_VERSION,
    req_id = next_req_id(),
    op = op,
  }
  local cookie = M.read_cookie(ws_root)
  if cookie then
    req_tbl.token = cookie
  end
  if params then
    for k, v in pairs(params) do
      req_tbl[k] = v
    end
  end

  local ok_enc, wire_bytes = pcall(M.encode_wire_request, req_tbl)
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
  send_pipe_rpc(op, params, callback)
end

-- ── Gutter Hunk Signs (`+`, `~`, `-`) & Dirty-Buffer-Safe Hunk Revert ───────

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

local function ensure_buffer_clean_for_revert(bufnr, rel_path)
  if not vim.bo[bufnr].modified then
    return true
  end
  local choice = 2
  if vim.fn and type(vim.fn.confirm) == "function" then
    choice = vim.fn.confirm(
      string.format("Wot: '%s' has unsaved buffer changes. Save before reverting hunk?", rel_path),
      "&Save and Revert\n&Cancel",
      2
    )
  end
  if choice ~= 1 then
    vim.notify(
      string.format("Wot: refused to revert hunk in modified buffer '%s' (save changes first)", rel_path),
      vim.log.levels.WARN
    )
    return false
  end
  local ok_save, save_err = pcall(function()
    vim.api.nvim_buf_call(bufnr, function()
      vim.cmd("write")
    end)
  end)
  if not ok_save or vim.bo[bufnr].modified then
    vim.notify(
      string.format("Wot: could not save '%s' before hunk revert (%s)", rel_path, tostring(save_err or "still modified")),
      vim.log.levels.ERROR
    )
    return false
  end
  return true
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
  if not ensure_buffer_clean_for_revert(bufnr, rel_path) then
    return
  end
  local cursor_line = vim.api.nvim_win_get_cursor(0)[1]

  M.request("scm_hunk_diff", { ws_root = ws_root, path = rel_path }, function(err, data)
    if err then
      vim.notify("Wot: " .. err, vim.log.levels.ERROR)
      return
    end
    if not vim.api.nvim_buf_is_valid(bufnr) then
      return
    end
    if vim.bo[bufnr].modified then
      vim.notify(
        string.format("Wot: '%s' was modified before revert; save changes and retry", rel_path),
        vim.log.levels.WARN
      )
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

-- ── Inline Blame Virtual Text (`change_prefix` + Summary, Never `main@0`) ──

local function first_single_line(s)
  if not s or s == "" then
    return ""
  end
  local line = s:match("^([^\r\n]*)") or ""
  return trim_str(line)
end

function M.format_blame_entry(entry)
  local by = (entry.by and entry.by ~= "") and entry.by or "unknown"
  local has_main = type(entry.main_seq) == "number" and entry.main_seq > 0
  local prefix = entry.change_prefix and trim_str(entry.change_prefix) or ""
  local origin
  if prefix ~= "" and has_main then
    origin = string.format("%s (main@%d)", prefix, entry.main_seq)
  elseif prefix ~= "" then
    origin = prefix
  elseif has_main then
    origin = string.format("main@%d", entry.main_seq)
  elseif entry.rev and trim_str(entry.rev) ~= "" then
    local clean_rev = trim_str(entry.rev):gsub("^blake3:", "")
    origin = clean_rev:sub(1, 12)
  else
    origin = "working"
  end
  local raw_summary = (entry.summary and trim_str(entry.summary) ~= "") and entry.summary or entry.desc
  local summary = first_single_line(raw_summary)
  if summary ~= "" then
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
    virt_text = { { M.format_blame_entry(entry), "WotBlameVirtText" } },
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

-- ── `wot_radar` Collision Warnings, `scm_describe` & Status Buffer (`<leader>ws`) ──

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

local function op_badge(op, has_old_path)
  if has_old_path or op == "rename" or op == "renamed" then
    return "R"
  elseif op == "add" then
    return "A"
  elseif op == "del" then
    return "D"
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
  local main_lbl = (type(status.main_seq) == "number" and status.main_seq > 0)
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

  -- 1. Collect & deduplicate conflicts first so conflicted files are not repeated in Changed/Untracked.
  local conflict_set = {}
  local conflict_paths = {}
  local raw_conflicts = status.conflicts or {}
  for i = 1, #raw_conflicts do
    local c = raw_conflicts[i]
    local p = type(c) == "string" and c or c.path
    if p and p ~= "" and not conflict_set[p] then
      conflict_set[p] = true
      table.insert(conflict_paths, p)
    end
  end

  local raw_changed = status.changed or {}
  local changed_items = {}
  local changed_set = {}
  for i = 1, #raw_changed do
    local item = raw_changed[i]
    local p = type(item) == "string" and item or item.path
    local is_conf = type(item) == "table" and item.is_conflict == true
    if p and p ~= "" then
      if is_conf then
        if not conflict_set[p] then
          conflict_set[p] = true
          table.insert(conflict_paths, p)
        end
      elseif not conflict_set[p] and not changed_set[p] then
        changed_set[p] = true
        table.insert(changed_items, item)
      end
    end
  end

  if #conflict_paths > 0 then
    table.insert(lines, string.format("Conflicts (%d) [your change / base / incoming]:", #conflict_paths))
    for i = 1, #conflict_paths do
      local p = conflict_paths[i]
      table.insert(lines, string.format("  [!] %s", p))
      line_paths[#lines] = join_path(ws_root, p)
    end
    table.insert(lines, "")
  end

  table.insert(lines, string.format("Changed (%d):", #changed_items))
  if #changed_items == 0 then
    table.insert(lines, "  (working copy clean)")
  else
    for i = 1, #changed_items do
      local item = changed_items[i]
      local p = type(item) == "string" and item or item.path
      local op = type(item) == "string" and "mod" or (item.op or "mod")
      local old_p = (type(item) == "table" and item.old_path and item.old_path ~= "" and item.old_path ~= p)
          and item.old_path
        or nil
      local suffix = old_p and (" <- " .. old_p) or ""
      table.insert(lines, string.format("  [%s] %s%s", op_badge(op, old_p ~= nil), p, suffix))
      line_paths[#lines] = join_path(ws_root, p)
    end
  end
  table.insert(lines, "")

  local raw_untracked = status.untracked or {}
  local untracked_paths = {}
  local untracked_set = {}
  for i = 1, #raw_untracked do
    local u = raw_untracked[i]
    local p = type(u) == "string" and u or u.path
    if p and p ~= "" and not conflict_set[p] and not changed_set[p] and not untracked_set[p] then
      untracked_set[p] = true
      table.insert(untracked_paths, p)
    end
  end
  if #untracked_paths > 0 then
    table.insert(lines, string.format("Untracked (%d):", #untracked_paths))
    for i = 1, #untracked_paths do
      local p = untracked_paths[i]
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

function M.describe_change(message)
  local ws_root = M.find_workspace_root(vim.api.nvim_buf_get_name(0))
  local msg = message and trim_str(message) or ""
  if msg == "" then
    if vim.fn and type(vim.fn.input) == "function" then
      msg = trim_str(vim.fn.input("Describe @ change: "))
    end
  end
  if msg == "" then
    return
  end
  M.request("scm_describe", { ws_root = ws_root, message = msg }, function(err, _)
    if err then
      vim.notify("Wot: failed to update description — " .. err, vim.log.levels.ERROR)
      return
    end
    M.refresh_status(ws_root, false)
    vim.notify("Wot: updated @ description", vim.log.levels.INFO)
  end)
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

--- Statusline component (`"@ kmpq | main@17"` when `main_seq > 0`, else `"@ kmpq | main"`).
function M.statusline()
  local st = state.last_status
  if not st then
    return ""
  end
  local cid = st.change_prefix or (st.change_id and st.change_id:sub(1, 8)) or "working"
  local main_lbl = (type(st.main_seq) == "number" and st.main_seq > 0)
      and string.format("main@%d", st.main_seq)
    or "main"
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

    vim.api.nvim_create_user_command("WotDescribe", function(cmd_opts)
      M.describe_change(cmd_opts.args)
    end, { nargs = "*", desc = "Update active @ change description" })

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
