on run argv
 set starting to (item 1 of argv is "start")
 set pinned to (count of argv) is 2
 if pinned then set expectedPID to (item 2 of argv) as integer
 tell application "System Events"
  if pinned then
   set processesFound to get every application process whose name is "Skydive"
   if (count of processesFound) is not 1 then return "unavailable"
   set ownerProcess to item 1 of processesFound
   if (bundle identifier of ownerProcess is not "com.openai.sky.dive") or (unix id of ownerProcess is not expectedPID) then return "unavailable"
  end if
  if not (exists process "Skydive") then
   if pinned then return "unavailable"
   if not starting then return "off"
   do shell script "/usr/bin/open -g /Applications/ChatGPT.app/Contents/Resources/Skydive.app"
   delay 1
  end if
  tell process "Skydive"
   if pinned then
    if unix id is not expectedPID or bundle identifier is not "com.openai.sky.dive" then return "unavailable"
   end if
   set sessionMenu to a reference to menu 1 of menu bar item "Session" of menu bar 1
   if starting then
    if not (exists menu item "Start Voice" of sessionMenu) then return "busy"
    log "VCPC_START_ATTEMPT"
    click menu item "Start Voice" of sessionMenu
    if pinned then log "VCPC_START_CLICKED"
   else
    if exists menu item "Stop Voice" of sessionMenu then click menu item "Stop Voice" of sessionMenu
   end if
   repeat 32 times
    delay 0.15
    if pinned then
     if unix id is not expectedPID then return "unavailable"
    end if
    if starting then
     try
      tell group 2 of group 1 of window "Skydive Launcher"
       if (help of buttons) contains "Mute microphone" then return "on"
       if (value of buttons of group 1) contains "Listening" then return "on"
      end tell
     end try
    else
     if exists menu item "Start Voice" of sessionMenu then return "off"
    end if
   end repeat
   return "unknown"
  end tell
 end tell
end run
