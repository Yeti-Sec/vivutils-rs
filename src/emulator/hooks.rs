//! API hooks for emulation.

use crate::types::FunctionApi;

/// Hook trait for intercepting API calls during emulation.
///
/// A hook overrides an API encountered by an emulator.
/// Returning `HookResult::Handled` indicates the hook handled the function.
/// This should include returning from the function and cleaning up the stack.
pub trait Hook: Send {
    /// Called when an API is encountered.
    ///
    /// Returns `HookResult::Handled` if the hook handled the call.
    fn handle(&mut self, api: &FunctionApi, argv: &[u64]) -> HookResult;
}

/// Result from a hook.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookResult {
    /// Hook did not handle the call, continue to next hook.
    NotHandled,
    /// Hook handled the call.
    Handled,
    /// Stop emulation.
    StopEmulation,
}

/// A hook implemented as a function.
pub struct FnHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    func: F,
}

impl<F> FnHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    /// Create a new function-based hook.
    pub fn new(func: F) -> Self {
        Self { func }
    }
}

impl<F> Hook for FnHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    fn handle(&mut self, api: &FunctionApi, argv: &[u64]) -> HookResult {
        tracing::trace!("[hook] FnHook: name={}", api.function_name);
        (self.func)(api, argv)
    }
}

/// A hook that matches a specific function name.
pub struct NamedHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    name: String,
    func: F,
}

impl<F> NamedHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    /// Create a new named hook.
    pub fn new(name: impl Into<String>, func: F) -> Self {
        Self {
            name: name.into(),
            func,
        }
    }
}

impl<F> Hook for NamedHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    fn handle(&mut self, api: &FunctionApi, argv: &[u64]) -> HookResult {
        let matched = api.function_name == self.name;
        tracing::trace!(
            "[hook] NamedHook: expected={}, actual={}, match={}",
            self.name,
            api.function_name,
            matched
        );
        if matched {
            (self.func)(api, argv)
        } else {
            HookResult::NotHandled
        }
    }
}

/// A hook that collects call information.
#[derive(Default)]
pub struct RecordingHook {
    /// Recorded calls.
    pub calls: Vec<RecordedCall>,
}

/// A recorded API call.
#[derive(Debug, Clone)]
pub struct RecordedCall {
    /// Function name.
    pub name: String,
    /// Arguments.
    pub args: Vec<u64>,
}

impl RecordingHook {
    /// Create a new recording hook.
    pub fn new() -> Self {
        Self::default()
    }

    /// Get all recorded calls.
    pub fn get_calls(&self) -> &[RecordedCall] {
        &self.calls
    }

    /// Clear recorded calls.
    pub fn clear(&mut self) {
        self.calls.clear();
    }
}

impl Hook for RecordingHook {
    fn handle(&mut self, api: &FunctionApi, argv: &[u64]) -> HookResult {
        tracing::trace!(
            "[hook] Recording: name={}, call_count={}",
            api.function_name,
            self.calls.len() + 1
        );
        self.calls.push(RecordedCall {
            name: api.function_name.clone(),
            args: argv.to_vec(),
        });
        HookResult::NotHandled // Let other hooks handle it
    }
}

/// Create a hook from a closure.
pub fn hook<F>(func: F) -> FnHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    FnHook::new(func)
}

/// Create a named hook from a closure.
pub fn named_hook<F>(name: impl Into<String>, func: F) -> NamedHook<F>
where
    F: FnMut(&FunctionApi, &[u64]) -> HookResult + Send,
{
    NamedHook::new(name, func)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_recording_hook() {
        let mut hook = RecordingHook::new();
        let api = FunctionApi::new(
            "int".to_string(),
            "".to_string(),
            None,
            "test_func".to_string(),
            vec![],
        );

        hook.handle(&api, &[1, 2, 3]);
        assert_eq!(hook.calls.len(), 1);
        assert_eq!(hook.calls[0].name, "test_func");
        assert_eq!(hook.calls[0].args, vec![1, 2, 3]);

        hook.clear();
        assert!(hook.calls.is_empty());
    }

    #[test]
    fn test_named_hook() {
        let mut called = false;
        let mut hook = named_hook("target_func", |_api, _argv| {
            called = true;
            HookResult::Handled
        });

        let api = FunctionApi::new(
            "int".to_string(),
            "".to_string(),
            None,
            "other_func".to_string(),
            vec![],
        );
        let result = hook.handle(&api, &[]);
        assert_eq!(result, HookResult::NotHandled);

        let api = FunctionApi::new(
            "int".to_string(),
            "".to_string(),
            None,
            "target_func".to_string(),
            vec![],
        );
        let result = hook.handle(&api, &[]);
        assert_eq!(result, HookResult::Handled);
    }
}
