export function assertSimulated(state) {
  if (!state || state.simulated !== true) {
    throw new Error('агент не в режиме симуляции (simulated != true): e2e меняет режим и потери, запуск отклонён, лаборатория не тронута');
  }
}
