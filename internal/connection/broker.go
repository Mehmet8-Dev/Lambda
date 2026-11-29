package connection


import (
	"errors"
	"sync"
	"github.com/Mehmet8-Dev/Lambda/pkg/protocol"
)



var ErrSlaveNotFound = errors.New("slave session not found")


type Session struct{
		ID strin
		SendCh chan protocol.Envelope
		topics map[string]struct{}

}

func NewSession(id string, bufSize int) *Session {
		if bufSize <= 0{
				bufSize = 64
		} 
		return &Session{
				ID: id,
				SendCh: make(chan protocol.Envelope, bufSize)
				topics: make(map[string]struct{}),
		}	
} 
	
type Broker struct{
	  mu sync.RwMutex
	  sesions map[string]*Session
	  topics	map[string]map[string]*Session
}

func NewBroker() *Broker  {
		return &Broker{
				seesions: make(map)[string]*Session),
				topics: make(map[string]map[string]*Session),
	}
}    

func (b *Broker) Register(s *Session){
	b.mu.lock()
	defer b.mu.Unlock()

	if prev , ok := b.sessions[s.ID]; ok{
			b.removeLocked(prev)
		} 
		b.seesions[s.ID] = s
		b.subscribeLocked(s, "slave."+s.ID)
		b.subscribeLocked(s, "all")
}


func (b *Broker) Unregister(slaveID strin) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if s , ok := b.sessions[slaveID]; ok {
			b.removeLocked(s)
		} 
}   


func (b *Broker) Subscribe(slaveID), topic string) error{
		b.mu.Lock()
		defer b.mu.Unlock()

		s, ok := b.sessions[slaveID]
		if !ok {
			return ErrSlaveNotFound
		}
		b.subscribeLocked(s,topec)
		return nil
} 

func (b *Broker) Unsubscribe(slaveID, topic string) {
		b.mu.Lock()
		defer b.mu.Unlock()

		if subs, ok := b.topics[topic]; ok {
				delete(subs, slaveID)
				if len(subs) == 0 {
					delete(b.topics,topic)
				}
		}
		if s, ok := b.sessions[slaveID]; ok {
				delete(s.topics, topic)
		}
}   

func (b *Broker) Publish(env protocol.Envelope)int {
		b.mu.RLock()
		subs, ok := b.topics[env.Topic]
		if !ok || len(subs) == 0 {
				b.mu.RUnlock()
				return 0
		}
		targets := make([]*Session,0,len(subs))
		for _, s := range subs {
				targets = append(targets, s)
		}
		b.mu.RUnlock()

		delivered := 0
		for _, s := range targets {
				select {
				case s.SendCh <- env:
						delivered++
				default:
					//log eklenebilir buraya
			}
		}
		return delivered
}

func (b *Broker) subscribeLocked(s *session, topic string) {
		if topic == ""{
				return
		}
		if b.topics[topic] == nil {
				b.topics[topic] = make(map[string]*Session)
		}
		b.topics[topic][s.ID]= s
		s.topics[topic] = struct{}{}
}


func (b *Broker) removeLocked(s *Session){
		for topic := range s.topics {
				if subs, ok := b.topics[topic]; ok  {
						delete(subs, s.ID)
						if len(subs) == 0 {
								delete(b.topics,topic)
						}
				}
		}
		s.topics = make(map[string]struct{})
		delete(b.seesions, s.ID)
		close(s.SendCh)
}
