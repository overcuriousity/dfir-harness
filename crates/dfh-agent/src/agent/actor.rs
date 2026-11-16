//! The actor that owns a session's commands, and the handle that sends them.

use std::sync::Arc;

use dfh_provider::Message;
use dfh_session::{SealOutcome, SealReason};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::{Asking, Core, Lane, Prompt, State};
use crate::approval::Answer;
use crate::error::{AgentError, Result};
use crate::events::Event;
use crate::proxy::BoxFuture;
use crate::tree::TreeNode;

pub(super) enum Command {
    Message { lane: Lane, prompt: Prompt },
    Abort,
    SetModel { name: String, reply: oneshot::Sender<Result<()>> },
    Answer { id: String, answer: Answer },
    State(oneshot::Sender<State>),
    Messages(oneshot::Sender<Vec<(String, Message)>>),
    Replay(oneshot::Sender<Vec<Event>>),
    Seal(oneshot::Sender<Result<Option<SealOutcome>>>),
    Tree(oneshot::Sender<Vec<TreeNode>>),
    Compact(oneshot::Sender<Result<()>>),
    Branch { entry: String, reply: oneshot::Sender<Result<()>> },
    Label { entry: String, label: Option<String>, reply: oneshot::Sender<Result<()>> },
    Shutdown(oneshot::Sender<Result<()>>),
}

#[derive(Clone)]
pub struct AgentHandle {
    commands: UnboundedSender<Command>,
}

impl AgentHandle {
    pub(super) fn new(commands: UnboundedSender<Command>) -> AgentHandle {
        AgentHandle { commands }
    }

    /// Starts a run; while one is running, the prompt is a follow-up.
    pub fn prompt(&self, text: String, images: Vec<(String, String)>) -> Result<()> {
        self.tell(Command::Message { lane: Lane::FollowUp, prompt: Prompt { text, images } })
    }

    /// A message for the running agent: it goes in after the tool calls of the current message, none of which is
    /// skipped. While idle it starts a run.
    pub fn steer(&self, text: String) -> Result<()> {
        self.tell(Command::Message { lane: Lane::Steering, prompt: Prompt { text, images: Vec::new() } })
    }

    /// A message for when the current run would end: it continues the run instead. While idle it starts one.
    pub fn follow_up(&self, text: String) -> Result<()> {
        self.tell(Command::Message { lane: Lane::FollowUp, prompt: Prompt { text, images: Vec::new() } })
    }

    /// Ends what is running: the model stream is dropped, the worker's process tree killed, an open question
    /// withdrawn, both queues emptied. While idle it does nothing.
    pub fn abort(&self) -> Result<()> {
        self.tell(Command::Abort)
    }

    /// Answers the question of an `ApprovalRequest`; an id that is not open is ignored.
    pub fn answer(&self, approval_id: String, answer: Answer) {
        self.send(Command::Answer { id: approval_id, answer });
    }

    pub async fn state(&self) -> Result<State> {
        self.request(Command::State).await
    }

    /// The `message` entries on the branch, root first: (entry id, message).
    pub async fn messages(&self) -> Result<Vec<(String, Message)>> {
        self.request(Command::Messages).await
    }

    /// The branch as the events a session that produced it reported: `MessageEnd`, `ToolStart`, `ToolEnd` and
    /// the `CompactionEnd` of each summary, root first. What an interface shows after a resume or a branch.
    pub async fn replay(&self) -> Result<Vec<Event>> {
        self.request(Command::Replay).await
    }

    /// Summarises the older part of the conversation now. Refused while a run is in progress, and when there is
    /// nothing to cut.
    pub async fn compact(&self) -> Result<()> {
        self.request(Command::Compact).await?
    }

    /// Uses the model `name` from the next request on and records it in a `model_change` entry. Refused while a
    /// run is in progress.
    pub async fn set_model(&self, name: String) -> Result<()> {
        self.request(|reply| Command::SetModel { name, reply }).await?
    }

    /// Every entry of the session, in log order.
    pub async fn tree(&self) -> Result<Vec<TreeNode>> {
        self.request(Command::Tree).await
    }

    /// Moves the leaf to `entry_id`: the next prompt continues from there. The entries of the branch left behind
    /// stay in the log; a `model_change` entry is written where the new branch does not record the model, prompt
    /// and profile in use. Refused while a run is in progress.
    pub async fn branch(&self, entry_id: String) -> Result<()> {
        self.request(|reply| Command::Branch { entry: entry_id, reply }).await?
    }

    /// Appends a `label` entry for `entry_id`; `None` removes its label.
    pub async fn label(&self, entry_id: String, label: Option<String>) -> Result<()> {
        self.request(|reply| Command::Label { entry: entry_id, label, reply }).await?
    }

    /// Seals the session now (reason `manual`); `None` when there was nothing to seal.
    pub async fn seal(&self) -> Result<Option<SealOutcome>> {
        self.request(Command::Seal).await?
    }

    /// Ends a running run, appends `close`, seals (reason `close`) and stops the agent; the session is released
    /// when this returns.
    pub async fn shutdown(self) -> Result<()> {
        self.request(Command::Shutdown).await?
    }

    fn tell(&self, command: Command) -> Result<()> {
        self.commands.send(command).map_err(|_| AgentError::Stopped)
    }

    fn send(&self, command: Command) {
        if self.commands.send(command).is_err() {
            tracing::debug!("a command reached an agent that has stopped");
        }
    }

    async fn request<T>(&self, command: impl FnOnce(oneshot::Sender<T>) -> Command) -> Result<T> {
        let (reply, answer) = oneshot::channel();
        self.commands.send(command(reply)).map_err(|_| AgentError::Stopped)?;
        answer.await.map_err(|_| AgentError::Stopped)
    }
}

/// Takes commands while a run goes on, so that questions are answered, messages queued and state reported during
/// it. One thing runs at a time: a run, or a compaction, model change or branch asked for outside one. What only
/// reads the session, seals it or labels an entry is answered beside it, so that the actor never waits for the log
/// or for gpg.
pub(super) async fn actor(core: Arc<Core>, mut inbox: UnboundedReceiver<Command>, asking: Option<Arc<Asking>>) {
    let mut running: Option<BoxFuture<'static, ()>> = None;
    let mut cancel = CancellationToken::new();
    let mut beside: JoinSet<()> = JoinSet::new();
    let reply = loop {
        // What arrived between a run's last look at the queues and its end starts the next run.
        if running.is_none() {
            let waiting = core.take_next();
            if !waiting.is_empty() {
                cancel = CancellationToken::new();
                running = Some(Box::pin(core.clone().run(waiting, cancel.clone())));
            }
        }
        tokio::select! {
            () = until_done(&mut running) => running = None,
            Some(_) = beside.join_next(), if !beside.is_empty() => {}
            command = inbox.recv() => match command {
                None => break None,
                Some(Command::Shutdown(reply)) => break Some(reply),
                Some(Command::Message { lane, prompt }) => {
                    if running.is_some() {
                        core.enqueue(lane, prompt);
                    } else {
                        cancel = CancellationToken::new();
                        running = Some(Box::pin(core.clone().run(vec![prompt], cancel.clone())));
                    }
                }
                Some(Command::Abort) => {
                    cancel.cancel();
                    core.clear_queues();
                }
                Some(Command::SetModel { name, reply }) => {
                    if running.is_some() {
                        let _ = reply.send(Err(AgentError::Busy));
                    } else {
                        cancel = CancellationToken::new();
                        let (core, cancel) = (core.clone(), cancel.clone());
                        running = Some(Box::pin(async move {
                            let _ = reply.send(core.set_model(name, &cancel).await);
                        }));
                    }
                }
                Some(Command::Answer { id, answer }) => match &asking {
                    Some(asking) => asking.answer(&id, answer),
                    None => tracing::debug!(%id, "an answer arrived, but no question is asked"),
                },
                Some(Command::State(reply)) => {
                    let (core, busy) = (core.clone(), running.is_some());
                    beside.spawn(read(reply, "state", move || core.state(busy)));
                }
                Some(Command::Messages(reply)) => {
                    let core = core.clone();
                    beside.spawn(read(reply, "messages", move || core.messages()));
                }
                Some(Command::Replay(reply)) => {
                    let core = core.clone();
                    beside.spawn(read(reply, "branch", move || core.replay()));
                }
                Some(Command::Tree(reply)) => {
                    let core = core.clone();
                    beside.spawn(read(reply, "tree", move || core.tree()));
                }
                Some(Command::Seal(reply)) => {
                    let core = core.clone();
                    beside.spawn(async move {
                        let _ = reply.send(core.seal(SealReason::Manual).await);
                    });
                }
                Some(Command::Label { entry, label, reply }) => {
                    let core = core.clone();
                    beside.spawn(async move {
                        let _ = reply.send(core.label(entry, label).await);
                    });
                }
                Some(Command::Compact(reply)) => {
                    if running.is_some() {
                        let _ = reply.send(Err(AgentError::Busy));
                    } else {
                        cancel = CancellationToken::new();
                        let (core, cancel) = (core.clone(), cancel.clone());
                        running = Some(Box::pin(async move {
                            let _ = reply.send(core.compact_on_request(&cancel).await);
                        }));
                    }
                }
                Some(Command::Branch { entry, reply }) => {
                    if running.is_some() {
                        let _ = reply.send(Err(AgentError::Busy));
                    } else {
                        let core = core.clone();
                        running = Some(Box::pin(async move {
                            let _ = reply.send(core.branch(entry).await);
                        }));
                    }
                }
            },
        }
    };
    // From here on a command is refused, not accepted and then lost.
    inbox.close();
    cancel.cancel();
    if let Some(run) = running.take() {
        run.await;
    }
    // Each of them holds the session; `close` comes after the last.
    while beside.join_next().await.is_some() {}
    let closed = core.close().await;
    if let Err(error) = &closed {
        tracing::warn!(%error, "the session could not be closed");
    }
    // Releases the session (and its lock) before the caller hears that it is closed.
    drop(core);
    if let Some(reply) = reply {
        let _ = reply.send(closed);
    }
}

/// Reads the session on a blocking thread (an append may hold its lock while it syncs) and answers.
async fn read<T: Send + 'static>(
    reply: oneshot::Sender<T>,
    what: &'static str,
    read: impl FnOnce() -> T + Send + 'static,
) {
    match tokio::task::spawn_blocking(read).await {
        Ok(answer) => {
            let _ = reply.send(answer);
        }
        Err(error) => tracing::warn!(%error, what, "the session could not be read"),
    }
}

async fn until_done(running: &mut Option<BoxFuture<'static, ()>>) {
    match running {
        Some(run) => run.await,
        None => std::future::pending().await,
    }
}
