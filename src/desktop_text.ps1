# Windows UI Automation runs inside the existing timeout-controlled PowerShell job.
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]$windowHandle)
if ($null -eq $root -or $root.Current.ProcessId -ne $windowProcess) {
    throw 'The foreground window is no longer available'
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WinremoteUiTextNative {
    [StructLayout(LayoutKind.Sequential)]
    private struct GuiInfo {
        public int Size, Flags;
        public IntPtr Active, Focus, Capture, MenuOwner, MoveSize, Caret;
        public int Left, Top, Right, Bottom;
    }
    [DllImport("user32.dll")] private static extern bool GetGUIThreadInfo(int thread, ref GuiInfo info);
    [DllImport("user32.dll")] private static extern bool IsChild(IntPtr parent, IntPtr child);
    public static IntPtr FocusedChild(IntPtr window) {
        var info = new GuiInfo { Size = Marshal.SizeOf(typeof(GuiInfo)) };
        return GetGUIThreadInfo(0, ref info) && info.Active == window && IsChild(window, info.Focus)
            ? info.Focus : IntPtr.Zero;
    }
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")]
    public static extern int GetWindowLong(IntPtr hWnd, int index);
    [DllImport("user32.dll", EntryPoint = "GetClassNameW", CharSet = CharSet.Unicode)]
    public static extern int GetClassName(IntPtr hWnd, System.Text.StringBuilder name, int capacity);
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW")]
    public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint message, IntPtr wParam,
        IntPtr lParam, uint flags, uint timeout, out IntPtr result);
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", CharSet = CharSet.Unicode)]
    public static extern IntPtr ReadWindowText(IntPtr hWnd, uint message, IntPtr capacity,
        System.Text.StringBuilder text, uint flags, uint timeout, out IntPtr result);
}
'@

function Is-NativeEdit([IntPtr]$handle) {
    if ($handle -eq [IntPtr]::Zero) { return $false }
    $class = New-Object Text.StringBuilder 256
    [void][WinremoteUiTextNative]::GetClassName($handle, $class, $class.Capacity)
    return ($class.ToString() -match '^(Edit$|RichEdit|WindowsForms[0-9]+[.](EDIT|RICHEDIT[^.]*)[.])')
}

function Is-Protected($element, [IntPtr]$nativeHandle = [IntPtr]::Zero) {
    $info = $element.Current
    if ($info.IsPassword) { return $true }
    $handle = if ($nativeHandle -ne [IntPtr]::Zero) { $nativeHandle } else { [IntPtr]$info.NativeWindowHandle }
    if (Is-NativeEdit $handle) {
        # WinForms can mask the Edit value without a reliable IsPassword property.
        if (([WinremoteUiTextNative]::GetWindowLong($handle, -16) -band 0x20) -ne 0) { return $true }
        $mask = [IntPtr]::Zero
        $success = [WinremoteUiTextNative]::SendMessageTimeout($handle, 0xD2, [IntPtr]::Zero,
                [IntPtr]::Zero, 2, 200, [ref]$mask)
        return ($success -eq [IntPtr]::Zero -or $mask -ne [IntPtr]::Zero)
    }
    return $false
}

$walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
$lines = New-Object 'System.Collections.Generic.List[string]'
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$budget = @{ Remaining = 12000; Truncated = $false }

function Add-Text([string]$text) {
    if (!$selectionOnly) { $text = $text.Trim() }
    if ([string]::IsNullOrEmpty($text)) { return }
    if (!$seen.Add($text)) { return }
    $limit = $budget.Remaining - [int]($lines.Count -gt 0)
    if ($text.Length -gt $limit) {
        if ($limit -gt 0 -and [char]::IsHighSurrogate($text[$limit - 1])) { $limit-- }
        $text = $text.Substring(0, [Math]::Max(0, $limit))
        $budget.Truncated = $true
    }
    if ($text.Length -gt 0) {
        $budget.Remaining = $limit - $text.Length
        $lines.Add($text)
    }
}

function Read-Ranges($ranges) {
    for ($i = 0; $i -lt [Math]::Min($ranges.Length, 48); $i++) {
        if ($budget.Remaining -le 1) { $budget.Truncated = $true; break }
        $range = $ranges[$i]
        $limit = $budget.Remaining + 1
        $value = $range.GetText($limit)
        if ($value.Length -ge $limit) { $budget.Truncated = $true }
        Add-Text $value
    }
    if ($ranges.Length -gt 48) { $budget.Truncated = $true }
}

function Read-NativeSelection($element, [IntPtr]$nativeHandle = [IntPtr]::Zero) {
    if ($null -eq $element -or (Is-Protected $element $nativeHandle)) { return }
    $handle = if ($nativeHandle -ne [IntPtr]::Zero) { $nativeHandle } else { [IntPtr]$element.Current.NativeWindowHandle }
    if (!(Is-NativeEdit $handle)) { return }
    $pair = [IntPtr]::Zero
    $success = [WinremoteUiTextNative]::SendMessageTimeout($handle, 0xB0, [IntPtr]::Zero,
        [IntPtr]::Zero, 2, 200, [ref]$pair)
    $packed = $pair.ToInt64()
    if ($success -eq [IntPtr]::Zero -or $packed -lt 0 -or $packed -eq 4294967295) { return }
    $start = [int]($packed -band 65535)
    $end = [int](($packed -shr 16) -band 65535)
    if ($end -le $start) { return }
    $cap = [Math]::Min($end + 1, $start + $budget.Remaining + 2)
    $buffer = New-Object Text.StringBuilder $cap
    $count = [IntPtr]::Zero
    $success = [WinremoteUiTextNative]::ReadWindowText($handle, 0xD, [IntPtr]$cap,
        $buffer, 2, 200, [ref]$count)
    if ($success -ne [IntPtr]::Zero -and $buffer.Length -gt $start -and !(Is-Protected $element $handle)) {
        $length = [Math]::Min($end, $buffer.Length) - $start
        Add-Text ($buffer.ToString($start, $length))
    }
}

if ($selectionOnly) {
    $focused = [System.Windows.Automation.AutomationElement]::FocusedElement
    $path = New-Object 'System.Collections.Generic.List[System.Windows.Automation.AutomationElement]'
    $within = $false
    for ($item = $focused; $null -ne $item -and $path.Count -lt 32; $item = $walker.GetParent($item)) {
        if (Is-Protected $item) { break }
        $path.Add($item)
        $info = $item.Current
        if ($info.NativeWindowHandle -eq $windowHandle -and $info.ProcessId -eq $windowProcess) {
            $within = $true
            break
        }
    }
    if ($within) {
        foreach ($item in $path) {
            $pattern = $null
            if ($item.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern, [ref]$pattern)) {
                Read-Ranges ($pattern.GetSelection())
                if ($lines.Count -gt 0) { break }
            }
            Read-NativeSelection $item
            if ($lines.Count -gt 0) { break }
        }
    }
    if ($lines.Count -eq 0) {
        $focusHandle = [WinremoteUiTextNative]::FocusedChild([IntPtr]$windowHandle)
        if (Is-NativeEdit $focusHandle) {
            $native = [System.Windows.Automation.AutomationElement]::FromHandle($focusHandle)
            Read-NativeSelection $native $focusHandle
        }
    }
} else {
    $parents = New-Object 'System.Collections.Generic.Stack[System.Windows.Automation.AutomationElement]'
    $item = $walker.GetFirstChild($root)
    $visited = 0
    while ($null -ne $item -and $budget.Remaining -gt 1 -and $visited -lt 96) {
        $visited++
        $child = $null
        if (!(Is-Protected $item) -and !$item.Current.IsOffscreen) {
            $pattern = $null
            $before = $lines.Count
            if ($item.TryGetCurrentPattern([System.Windows.Automation.TextPattern]::Pattern, [ref]$pattern)) {
                Read-Ranges ($pattern.GetVisibleRanges())
            }
            if ($lines.Count -eq $before) {
                $name = $item.Current.Name
                if ($name.Length -gt 512) { $name = $name.Substring(0, 512); $budget.Truncated = $true }
                Add-Text $name
                if ($parents.Count -lt 23) { $child = $walker.GetFirstChild($item) }
                else { $budget.Truncated = $true }
            }
        }
        if ($null -ne $child) {
            $parents.Push($item)
            $item = $child
        } else {
            $item = $walker.GetNextSibling($item)
            while ($null -eq $item -and $parents.Count -gt 0) {
                $item = $walker.GetNextSibling($parents.Pop())
            }
        }
    }
    if ($null -ne $item) { $budget.Truncated = $true }
}
@{ window_title = $root.Current.Name; text = ($lines -join "`n"); truncated = $budget.Truncated } | ConvertTo-Json -Compress
