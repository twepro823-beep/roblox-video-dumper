-- Apex Video Dumper Companion
-- Scans VideoFrames, watches new/changed Video properties, hooks RegisterSessionEncryptedAsset,
-- and logs discovered video asset IDs + session keys to video_dumper_log.json in Apex workspace.

local ContentProvider = game:GetService("ContentProvider")
local HttpService = game:GetService("HttpService")
local Players = game:GetService("Players")

local env = getgenv()
local b64 = base64encode or (base64 and base64.encode)

local function encodeKey(k)
	if type(k) ~= "string" then
		return tostring(k)
	end
	if b64 then
		return b64(k)
	end
	return k
end

env._videoDumperRecords = env._videoDumperRecords or {}
local seen = env._videoDumperSeen or {}
env._videoDumperSeen = seen

local function saveLog()
	if writefile then
		local ok, err = pcall(function()
			writefile("video_dumper_log.json", HttpService:JSONEncode(env._videoDumperRecords))
		end)
		if not ok then
			warn("[VideoDumper] Failed to write video_dumper_log.json:", err)
		end
	end
end

local function recordVideo(source, assetUrl, extra)
	if type(assetUrl) ~= "string" or assetUrl == "" then
		return
	end
	local keyId = source .. "|" .. assetUrl
	if seen[keyId] then
		return
	end
	seen[keyId] = true

	local entry = {
		source = source,
		asset = assetUrl,
		place_id = game.PlaceId,
		timestamp = os.time(),
	}
	if type(extra) == "table" then
		for k, v in pairs(extra) do
			entry[k] = v
		end
	end
	table.insert(env._videoDumperRecords, entry)
	print(string.format("[VideoDumper] %s | asset=%s", source, assetUrl))
	saveLog()
end

local function attachVideoFrame(vf)
	if not vf:IsA("VideoFrame") then
		return
	end
	local function logFrame()
		if vf.Video ~= "" then
			recordVideo("VideoFrame", vf.Video, {
				path = vf:GetFullName(),
				resolution = string.format("%dx%d", vf.Resolution.X, vf.Resolution.Y),
				time_length = vf.TimeLength,
				playing = vf.Playing,
			})
		end
	end
	logFrame()
	vf:GetPropertyChangedSignal("Video"):Connect(logFrame)
end

-- Scan existing VideoFrames
local scanRoots = { workspace, game:GetService("ReplicatedStorage") }
local lp = Players.LocalPlayer
if lp then
	local pg = lp:FindFirstChildOfClass("PlayerGui")
	if pg then
		table.insert(scanRoots, pg)
	end
end

for _, root in ipairs(scanRoots) do
	for _, desc in ipairs(root:GetDescendants()) do
		if desc:IsA("VideoFrame") then
			attachVideoFrame(desc)
		end
	end
	root.DescendantAdded:Connect(function(desc)
		if desc:IsA("VideoFrame") then
			attachVideoFrame(desc)
		end
	end)
end

-- Hook ContentProvider.RegisterSessionEncryptedAsset once
if not env._videoDumperHooked and hookfunction and newcclosure then
	env._videoDumperHooked = true
	local orig = ContentProvider.RegisterSessionEncryptedAsset
	local old
	old = hookfunction(orig, newcclosure(function(self, assetId, key, ...)
		recordVideo("RegisterSessionEncryptedAsset", tostring(assetId), {
			key_b64 = encodeKey(key),
		})
		return old(self, assetId, key, ...)
	end))
	print("[VideoDumper] Hooked ContentProvider.RegisterSessionEncryptedAsset")
end

print("[VideoDumper] Companion active. Records logged:", #env._videoDumperRecords)
