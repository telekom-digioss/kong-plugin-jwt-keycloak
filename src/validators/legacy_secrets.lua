local function parse_legacy_secrets(secret_str, secret_is_base64)
  local list = {}
  for part in string.gmatch(secret_str, "[^,]+") do
    local s = part:match("^%s*(.-)%s*$")
    if s and s ~= "" then
      list[#list + 1] = s
    end
  end
  if #list == 0 then
    return nil
  end
  if not secret_is_base64 then
    return list
  end
  local decoded = {}
  for _, s in ipairs(list) do
    local raw = ngx.decode_base64(s)
    if not raw then
      return nil, "invalid base64 secret entry"
    end
    decoded[#decoded + 1] = raw
  end
  return #decoded > 0 and decoded or nil
end

return {
  parse_legacy_secrets = parse_legacy_secrets,
}
