-- Empty stdin is a read-only probe. Only the explicit submit path may activate Skydive.
use framework "Foundation"
use scripting additions

property phaseName : "input"
property wroteDraft : false

on run argv
 try
  set incoming to current application's NSFileHandle's fileHandleWithStandardInput()'s readDataToEndOfFile()
  set requestString to current application's NSString's alloc()'s initWithData:incoming encoding:4
  if requestString is missing value then return "invalidInput"
  set requestText to requestString as text
  set probing to ((length of requestText) is 0)
  if not probing and argv is not {"submit"} then return "invalidInput"
  return my checkInput(requestString, requestText, probing)
 on error number errorNumber
  if wroteDraft and phaseName is not in {"click", "receipt"} then set phaseName to "verify"
  return "error:" & phaseName & ":" & (errorNumber as text)
 end try
end run

on checkInput(requestString, requestText, probing)
 set phaseName to "process"
 tell application "System Events"
  set candidates to get every application process whose name is "Skydive"
  if (count of candidates) is 0 then return "notRunning"
  if (count of candidates) is not 1 then return "ambiguous"
  set my phaseName to "identity"
  tell (item 1 of candidates)
   if bundle identifier is not "com.openai.sky.dive" then return "unavailable"
   set my phaseName to "pid"
   set launcherPID to unix id
   -- Re-resolve all controls after activation and again after writing.
   repeat with passIndex from 1 to 3
    if (unix id is not launcherPID) or (bundle identifier is not "com.openai.sky.dive") then
     if not wroteDraft then return "unavailable"
     return "draft"
    end if
    set my phaseName to "session"
    if not (exists menu item "Start Voice" of menu 1 of menu bar item "Session" of menu bar 1) then
     if not wroteDraft then return "busy"
     return "draft"
    end if
    set my phaseName to "window"
    set launchers to get every window whose name is "Skydive Launcher"
    if (count of launchers) is not 1 then
     if not wroteDraft and (count of launchers) is 0 then return "noWindow"
     if not wroteDraft then return "ambiguous"
     return "draft"
    end if
    set my phaseName to "controls"
    set widgets to entire contents of (item 1 of launchers)
    set editor to missing value
    set submitButton to missing value
    set my phaseName to "editor"
    repeat with widget in widgets
     if role of widget is "AXTextArea" then
      if editor is not missing value then
       if not wroteDraft then return "ambiguous"
       return "draft"
      end if
      set editor to contents of widget
     else if role of widget is "AXButton" then
      set buttonLabel to description of widget
      if buttonLabel is in {"Stop generating", "Stop response", "停止生成", "停止响应", "Mute microphone"} then
       if not wroteDraft then return "busy"
       return "draft"
      end if
      if buttonLabel is in {"Send", "Send message", "发送", "发送消息"} then
       if submitButton is not missing value then
        if not wroteDraft then return "ambiguous"
        return "draft"
       end if
       set submitButton to contents of widget
      end if
     end if
    end repeat
    if editor is missing value then
     if not wroteDraft then return "unavailable"
     return "draft"
    end if
    -- Never focus, populate, or submit a different text area in this window.
    if description of editor is not "Instructions" then
     if not wroteDraft then return "unavailable"
     return "draft"
    end if
    if not wroteDraft then
     set my phaseName to "read"
     -- AXEnabled may be absent on a writable AXTextArea.
     if (value of editor is not "") or (enabled of editor is false) then return "busy"
     if (settable of attribute "AXValue" of editor) is not true then return "unavailable"
     if probing then return "ready"
    end if
    if passIndex is 1 then
     set my phaseName to "activate"
     set frontmost to true
     repeat 20 times
      if frontmost is true then exit repeat
      delay 0.05
     end repeat
     if frontmost is not true then return "background"
     set my phaseName to "focus"
     if unix id is not launcherPID or description of editor is not "Instructions" then return "unavailable"
     if focused of editor is not true then set focused of editor to true
    else if passIndex is 2 then
     set my phaseName to "focus"
     if frontmost is not true or focused of editor is not true then return "unfocused"
     if unix id is not launcherPID or description of editor is not "Instructions" then return "unavailable"
     if value of editor is not "" then return "busy"
     set my phaseName to "write"
     set value of editor to requestText
     set my wroteDraft to true
     delay 0.4
    end if
   end repeat
   set my phaseName to "verify"
   if frontmost is not true or focused of editor is not true or unix id is not launcherPID then return "lostFocus"
   set actualText to value of editor
   if ((requestString's isEqualToString:actualText) as boolean) is false then return "mismatch"
   if submitButton is missing value then return "return:" & (launcherPID as text)
   if (enabled of submitButton) is not true then return "disabledButton"
   set my phaseName to "click"
   click submitButton
   set my phaseName to "receipt"
   repeat 12 times
    delay 0.15
    if (value of editor is "") then return "sent"
   end repeat
   return "uncertain"
  end tell
 end tell
end checkInput
