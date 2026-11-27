package differential

func invalidSend(channel <-chan int) { channel <- 1 }
