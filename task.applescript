-- Empty stdin and compare are read-only. Archive never clicks or sends keys.
use framework "Foundation"
use scripting additions

property phaseName : "input"
property wroteDraft : false

on run argv
 set wroteDraft to false
 try
  set phaseName to "input"
  set incoming to current application's NSFileHandle's fileHandleWithStandardInput()'s readDataToEndOfFile()
  set requestString to current application's NSString's alloc()'s initWithData:incoming encoding:4
  if requestString is missing value then return "invalidInput"
  set requestText to requestString as text
  if argv is {} and requestText is "" then return my checkInput(requestString, requestText, "probe", 0)
  if requestText is "" then return "invalidInput"
  if argv is {"submit"} then return my checkInput(requestString, requestText, "submit", 0)
  if argv is {"compare"} then return my checkInput(requestString, requestText, "compare", 0)
  if (count of argv) is 2 then
   if item 1 of argv is in {"archive", "submit"} and (item 2 of argv as integer) > 0 then
    return my checkInput(requestString, requestText, item 1 of argv, (item 2 of argv) as integer)
   end if
  end if
  return "invalidInput"
 on error number errorNumber
  if wroteDraft and phaseName is not in {"click", "receipt"} then set phaseName to "verify"
  return "error:" & phaseName & ":" & (errorNumber as text)
 end try
end run

on checkInput(requestString, requestText, operationMode, expectedPID)
 set resultStage to my inspectInput(requestString, requestText, operationMode, expectedPID)
 -- SwiftUI can briefly replace the editor or publish a disabled send button.
 -- Only re-read the post-insertion phase. Never refocus, retype or retry an action.
 repeat 8 times
  if not wroteDraft or resultStage is not in {"draftWindow", "draftEditor", "disabledButton"} then exit repeat
  delay 0.15
  set resultStage to my inspectInput(requestString, requestText, "verify", writtenPID)
 end repeat
 return resultStage
end checkInput

property writtenPID : 0
on inspectInput(requestString, requestText, operationMode, expectedPID)
 set firstPass to 1
 if operationMode is "verify" then
  if not wroteDraft or expectedPID is 0 then return "invalidInput"
  set firstPass to 3
 end if
 set phaseName to "process"
 tell application "System Events"
  set candidates to get every application process whose name is "Skydive"
  if wroteDraft and (count of candidates) is not 1 then return "draftProcess"
  if (count of candidates) is 0 then return "notRunning"
  if (count of candidates) is not 1 then return "ambiguous"
  set my phaseName to "identity"
  tell (item 1 of candidates)
   if bundle identifier is not "com.openai.sky.dive" then
    if wroteDraft then return "draftProcess"
    return "unavailable"
   end if
   set my phaseName to "pid"
   set launcherPID to unix id
   if expectedPID is not 0 and launcherPID is not expectedPID then
    if wroteDraft then return "draftProcess"
    return "processChanged"
   end if
   -- Re-resolve all controls after activation and again after writing.
   repeat with passIndex from firstPass to 3
    if (unix id is not launcherPID) or (bundle identifier is not "com.openai.sky.dive") then
     if not wroteDraft then return "unavailable"
     return "draftProcess"
    end if
    if wroteDraft and frontmost is not true then return "lostFocus"
    set my phaseName to "session"
    if not (exists menu item "Start Voice" of menu 1 of menu bar item "Session" of menu bar 1) then
     if not wroteDraft then return "voiceBusy"
     return "draftVoice"
    end if
    if exists menu item "Stop Skydive" of menu 1 of menu bar item "Session" of menu bar 1 then
     if enabled of menu item "Stop Skydive" of menu 1 of menu bar item "Session" of menu bar 1 is true then
      if not wroteDraft then return "generating"
      return "draftBusy"
     end if
    end if
    set my phaseName to "window"
    set launchers to get every window whose name is "Skydive Launcher"
    if (count of launchers) is not 1 then
     if not wroteDraft and (count of launchers) is 0 then return "noWindow"
     if not wroteDraft then return "ambiguous"
     if (count of launchers) > 1 then return "draftAmbiguous"
     return "draftWindow"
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
       return "draftAmbiguous"
      end if
      set editor to contents of widget
     else if role of widget is "AXButton" then
      set buttonLabel to description of widget
      set buttonName to name of widget
      set busyLabels to {"Stop generating", "Stop response", "停止生成", "停止响应"}
      if buttonLabel is in {"Mute microphone", "静音麦克风"} or buttonName is in {"Mute microphone", "静音麦克风"} then
       if not wroteDraft then return "voiceBusy"
       return "draftVoice"
      end if
      if buttonLabel is in busyLabels or buttonName is in busyLabels then
       if not wroteDraft then return "generating"
       return "draftBusy"
      end if
      set sendLabels to {"Send", "Send message", "发送", "发送消息"}
      set buttonHint to missing value
      if exists attribute "AXHelp" of widget then set buttonHint to value of attribute "AXHelp" of widget
      if buttonLabel is in sendLabels or buttonName is in sendLabels or buttonHint is in sendLabels then
       if submitButton is not missing value then
        if not wroteDraft then return "ambiguous"
        return "draftAmbiguous"
       end if
       set submitButton to contents of widget
      end if
     end if
    end repeat
    if editor is missing value then
     if not wroteDraft then return "unavailable"
     return "draftEditor"
    end if
    -- Never focus, populate, or submit a different text area in this window.
    if not (my isInstructions(editor)) then
     if not wroteDraft then return "unavailable"
     return "draftEditor"
    end if
    if not wroteDraft then
     set my phaseName to "read"
     -- AXEnabled may be absent on a writable AXTextArea.
     if enabled of editor is false then return "editorDisabled"
     if (settable of attribute "AXValue" of editor) is not true then return "unavailable"
     set currentText to value of editor
     if currentText is missing value then return "unavailable"
     if operationMode is "archive" or (operationMode is "compare" and currentText is not "") then
      if ((requestString's isEqualToString:currentText) as boolean) is false then return "occupiedDraft"
      if operationMode is "compare" then return "matched:" & (launcherPID as text)
     else
      if currentText is not "" then return "occupiedDraft"
      if operationMode is "probe" or operationMode is "compare" then return "ready"
     end if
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
     if unix id is not launcherPID or not (my isInstructions(editor)) then return "unavailable"
     if focused of editor is not true then set focused of editor to true
    else if passIndex is 2 then
     set my phaseName to "focus"
     if frontmost is not true or focused of editor is not true then return "unfocused"
     if unix id is not launcherPID or not (my isInstructions(editor)) then return "unavailable"
     if operationMode is "archive" then
      -- A separate, one-use operation. Only the original failed task is
      -- supplied here, never the new prompt or a copy of arbitrary AX text.
      set my phaseName to "archive"
      if ((requestString's isEqualToString:(value of editor)) as boolean) is false then return "occupiedDraft"
      set value of editor to ""
      delay 0.25
      if value of editor is "" then return "archived"
      return "occupiedDraft"
     end if
     if operationMode is not "submit" then return "invalidInput"
     if value of editor is not "" then return "occupiedDraft"
     set my phaseName to "write"
     -- Prefer the editor's insertion path. Setting the whole AXValue may
     -- leave the displayed value out of sync with the app's draft.
     set canInsert to false
     if exists attribute "AXSelectedText" of editor then set canInsert to settable of attribute "AXSelectedText" of editor
     if frontmost is not true or focused of editor is not true or unix id is not launcherPID then return "lostFocus"
     if value of editor is not "" then return "occupiedDraft"
     if canInsert then
      set value of attribute "AXSelectedText" of editor to requestText
     else
      set value of editor to requestText
     end if
     set my writtenPID to launcherPID
     set my wroteDraft to true
     delay 0.4
    end if
   end repeat
   set my phaseName to "verify"
   if frontmost is not true or focused of editor is not true or unix id is not launcherPID then return "lostFocus"
   set actualText to value of editor
   if ((requestString's isEqualToString:actualText) as boolean) is false then return "mismatch"
   if enabled of editor is false then return "draftEditor"
   if submitButton is missing value then return "return:" & (launcherPID as text)
   if (enabled of submitButton) is not true then return "disabledButton"
   if not (my isInstructions(editor)) then return "lostFocus"
   if ((requestString's isEqualToString:(value of editor)) as boolean) is false then return "mismatch"
   if frontmost is not true or focused of editor is not true or unix id is not launcherPID then return "lostFocus"
   set my phaseName to "click"
   click submitButton
   set my phaseName to "receipt"
   repeat 12 times
    delay 0.15
    if unix id is not launcherPID then return "uncertain"
    set remainingText to value of editor
    if remainingText is missing value then return "uncertain"
    if remainingText is "" then return "sent"
    if ((requestString's isEqualToString:remainingText) as boolean) is false then return "uncertain"
   end repeat
   return "uncertain"
  end tell
 end tell
end inspectInput

-- Some text views expose the prompt through AXPlaceholderValue when populated.
on isInstructions(editor)
 tell application "System Events"
  set labelText to description of editor
  if labelText is "Instructions" then return true
  if labelText is not in {missing value, "", "text entry area", "text area"} then return false
  if not (exists attribute "AXPlaceholderValue" of editor) then return false
  return (value of attribute "AXPlaceholderValue" of editor) is "Instructions"
 end tell
end isInstructions
