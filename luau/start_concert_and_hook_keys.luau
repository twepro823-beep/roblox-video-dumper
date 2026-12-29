local ContentProvider = game:GetService("ContentProvider")
local HttpService = game:GetService("HttpService")
local ReplicatedStorage = game:GetService("ReplicatedStorage")
local Players = game:GetService("Players")
local RunService = game:GetService("RunService")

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

env._concertSegmentLog = env._concertSegmentLog or {}
env._concertSegmentSeq = env._concertSegmentSeq or 0

local function saveSegmentLog()
    if writefile then
        local ok, err = pcall(function()
            writefile("video_dumper_log.json", HttpService:JSONEncode(env._concertSegmentLog))
        end)
        if not ok then
            warn("[ConcertHook] Failed to write video_dumper_log.json:", err)
        end
    end
end

local function logSegment(source, assetId, key, extra)
    if assetId == nil or tostring(assetId) == "" then
        return
    end
    local idStr = tostring(assetId)
    local numericId = idStr:match("(%d+)$") or idStr
    local assetUrl = idStr:find("^rbxassetid://") and idStr or ("rbxassetid://" .. numericId)

    env._concertSegmentSeq = env._concertSegmentSeq + 1
    local entry = {
        seq = env._concertSegmentSeq,
        source = source,
        asset_id = numericId,
        asset = assetUrl,
        key_b64 = key ~= nil and encodeKey(key) or nil,
        place_id = game.PlaceId,
        timestamp = os.time(),
        clock = os.clock(),
    }
    if type(extra) == "table" then
        for k, v in pairs(extra) do
            entry[k] = v
        end
    end
    table.insert(env._concertSegmentLog, entry)
    saveSegmentLog()
    return entry
end

local localPlayer = Players.LocalPlayer or Players.PlayerAdded:Wait()
local playerScripts = localPlayer:WaitForChild("PlayerScripts", 10)
local reqVideos = playerScripts and (playerScripts:FindFirstChild("RequestVideos") or playerScripts:WaitForChild("RequestVideos", 10))
if reqVideos then
    reqVideos.Disabled = true
end

local vf0Val = reqVideos and (reqVideos:FindFirstChild("VideoFrameValue0") or reqVideos:WaitForChild("VideoFrameValue0", 5))
local vf1Val = reqVideos and (reqVideos:FindFirstChild("VideoFrameValue1") or reqVideos:WaitForChild("VideoFrameValue1", 5))
local vf0 = vf0Val and vf0Val.Value
local vf1 = vf1Val and vf1Val.Value

local activeFrame = vf0
local standbyFrame = vf1

if not env._concertKeyHookInstalled then
    env._concertKeyHookInstalled = true
    env._capturedVideoKeys = {}

    local origRegister = ContentProvider.RegisterSessionEncryptedAsset
    local oldRegister
    oldRegister = hookfunction(origRegister, newcclosure(function(self, assetId, key, ...)
        local entry = { asset = tostring(assetId), key_raw = key, key_b64 = encodeKey(key), time = os.clock() }
        table.insert(env._capturedVideoKeys, entry)
        logSegment("RegisterSessionEncryptedAsset", assetId, key)
        print(string.format("[HOOK RegisterSessionEncryptedAsset] asset=%s | key_b64=%s", entry.asset, entry.key_b64))
        return oldRegister(self, assetId, key, ...)
    end))

    local ReceivedVideoIdEvent = ReplicatedStorage:WaitForChild("ReceivedVideoIdEvent")
    ReceivedVideoIdEvent.OnClientEvent:Connect(function(payload)
        if type(payload) == "table" and payload.ID then
            local url = "rbxassetid://" .. tostring(payload.ID)
            logSegment("ReceivedVideoIdEvent", payload.ID, payload.key, { length = payload.length })
            print(string.format("[REMOTE ReceivedVideoIdEvent] ID=%s | key_b64=%s", tostring(payload.ID), encodeKey(payload.key)))
            if payload.key then
                ContentProvider:RegisterSessionEncryptedAsset(url, payload.key)
            end
        else
            print("[REMOTE ReceivedVideoIdEvent] payload=", tostring(payload))
        end
    end)

    local ReceivedNextVideoIdEvent = ReplicatedStorage:WaitForChild("ReceivedNextVideoIdEvent")
    ReceivedNextVideoIdEvent.OnClientEvent:Connect(function(payload)
        if type(payload) == "table" and payload.ID then
            local url = "rbxassetid://" .. tostring(payload.ID)
            logSegment("ReceivedNextVideoIdEvent", payload.ID, payload.key, { length = payload.length })
            print(string.format("[REMOTE ReceivedNextVideoIdEvent] ID=%s | key_b64=%s", tostring(payload.ID), encodeKey(payload.key)))
            if payload.key then
                ContentProvider:RegisterSessionEncryptedAsset(url, payload.key)
            end
            if env._concertStandbyFrame and env._concertActiveFrame and env._concertActiveFrame.Video ~= url then
                env._concertStandbyFrame.TimePosition = 0
                env._concertStandbyFrame.Video = url
            end
        else
            print("[REMOTE ReceivedNextVideoIdEvent] payload=", tostring(payload))
        end
    end)

    local PreloadVideosEvent = ReplicatedStorage:WaitForChild("PreloadVideosEvent")
    PreloadVideosEvent.OnClientEvent:Connect(function(list)
        if type(list) == "table" then
            for i, item in ipairs(list) do
                if type(item) == "table" and item.ID then
                    local url = "rbxassetid://" .. tostring(item.ID)
                    logSegment("PreloadVideosEvent", item.ID, item.key, {
                        preload_index = i,
                        length = item.length,
                    })
                    print(string.format("[REMOTE PreloadVideosEvent #%d] ID=%s | key_b64=%s | length=%s", i, tostring(item.ID), encodeKey(item.key), tostring(item.length)))
                    if item.key then
                        ContentProvider:RegisterSessionEncryptedAsset(url, item.key)
                    end
                end
            end
            if list[1] and list[1].ID and vf0 then
                vf0.TimePosition = 0
                vf0.Video = "rbxassetid://" .. tostring(list[1].ID)
            end
            if list[2] and list[2].ID and vf1 then
                vf1.TimePosition = 0
                vf1.Video = "rbxassetid://" .. tostring(list[2].ID)
            end
        else
            print("[REMOTE PreloadVideosEvent] payload=", tostring(list))
        end
    end)

    print("[ConcertHook] Installed RegisterSessionEncryptedAsset + video key remote hooks.")
end

local Networking = require(ReplicatedStorage.Modules.Networking)
if Networking.client and Networking.client.toggleScreenElements then
    Networking.client.toggleScreenElements(false)
end

local PreloadVideosEvent = ReplicatedStorage:WaitForChild("PreloadVideosEvent")
local RequestUpcomingVideoEvent = ReplicatedStorage:WaitForChild("RequestUpcomingVideoEvent")

local resolution = "720"
local fps = "30"

if env._concertLoopActive then
    env._concertLoopActive = false
    task.wait(0.2)
end
env._concertLoopActive = true
if vf0 and vf1 then
    env._concertActiveFrame = activeFrame
    env._concertStandbyFrame = standbyFrame
end

PreloadVideosEvent:FireServer(resolution, fps)

task.spawn(function()
    if not vf0 or not vf1 then
        warn("[ConcertStart] Could not find VideoFrameValue0/1")
        return
    end

    local deadline = os.clock() + 15
    while (vf0.Video == "" or not vf0.IsLoaded) and os.clock() < deadline do
        task.wait(0.1)
    end

    if not vf0.IsLoaded then
        warn("[ConcertStart] VideoFrame0 did not load in time.")
        return
    end

    activeFrame.TimePosition = 0
    activeFrame.Visible = true
    activeFrame.Playing = true
    standbyFrame.Visible = false
    standbyFrame.Playing = false
    logSegment("PlaybackStart", activeFrame.Video, nil)
    print("[ConcertStart] Concert started! Playing:", activeFrame.Video)

    if not env._concertSongStarted then
        env._concertSongStarted = true
        task.spawn(function()
            local SongHandler = require(ReplicatedStorage.Modules.SongHandler)
            SongHandler.PlaySong(0)
        end)
    end

    local swapping = false
    local conn
    conn = RunService.Heartbeat:Connect(function()
        if not env._concertLoopActive then
            conn:Disconnect()
            return
        end
        if swapping then
            return
        end
        if activeFrame.TimeLength > 0 and (activeFrame.TimePosition >= activeFrame.TimeLength - 0.25 or not activeFrame.Playing) then
            if standbyFrame.Video ~= "" and standbyFrame.IsLoaded then
                swapping = true
                standbyFrame.TimePosition = 0
                standbyFrame.Visible = true
                standbyFrame.Playing = true
                activeFrame.Visible = false
                activeFrame.Playing = false
                activeFrame.Video = ""
                activeFrame, standbyFrame = standbyFrame, activeFrame
                env._concertActiveFrame = activeFrame
                env._concertStandbyFrame = standbyFrame
                logSegment("PlaybackSwap", activeFrame.Video, nil)
                RequestUpcomingVideoEvent:FireServer(activeFrame.Video, resolution, fps)
                print("[ConcertStart] Crossfaded to next segment:", activeFrame.Video)
                task.delay(0.5, function()
                    swapping = false
                end)
            end
        end
    end)
end)
