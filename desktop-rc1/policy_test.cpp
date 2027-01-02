// This synthetic probe is never linked into the node or wallet.
#ifdef NDEBUG
#error This test requires assertions.
#endif
#include <array>
#include <reward-policy.h>
#include <cassert>
#include <iostream>
namespace S=VirtualCoinRewards;
namespace P=RewardPrototype;
namespace R=VirtualCoinRegistry;
int main(){
  long long m=0,b=0,t=0;
  for (int h=0;h<=31*S::HALVING_INTERVAL;++h) {
    auto r=S::Split(h);
    assert(S::Subsidy(h)==r.miner+r.participation+r.treasury);
    if(h>=1 && h<=9) assert(r.miner==19*COIN && r.participation==COIN && !r.treasury);
    if(h==50) assert(r.miner==5906825000LL && r.participation==COIN && !r.treasury);
    if(h==50000) assert(!r.miner && !r.participation && r.treasury==200000000LL*COIN);
    if(h==525000) assert(r.miner==9*COIN && r.participation==COIN);
    m+=r.miner;b+=r.participation;t+=r.treasury;
  }
  assert(m==1824375206825000LL && b==275624793175000LL && t==200000000LL*COIN);
  std::cout<<"Native scheduled allocation totals "<<m<<" "<<b<<" "<<t<<"\n";
  auto reg=R::Genesis(std::string(64,'a'));
  auto reward=P::State{};
  P::Bindings bindings;
  std::string script="5140"+std::string(128,'0');
  for(int j=0;j<3;j++){
    std::string id=std::string(64,'a'+j);
    bindings[id]=P::Binding{id+":0",script};
  }
  for(int h=1;h<=1560;++h){
    reg.height=h-1;
    if(h==1556) {
      for(const auto& [id,k]:bindings){
        reg.records[id]=R::Participant{k.bond,22,{}};
        for(int i=51;i<=310;++i) reg.records[id].heartbeats.insert(i);
      }
    }
    std::set<std::string> spent;
    if(h==1560) spent.insert(std::string(64,'b')+":0");
    const auto result=P::Connect(reward,reg,spent,bindings);
    reward=result.state;
    if(h==1560){
      int i=0;
      for(auto& [key,value]:result.payout){
        assert((value==std::array<long long,3>{183333333,133333333,183333334}.at(i)));
        std::cout<<value<<" ";++i;
      }
      assert(i==3);
      std::cout<<"\n";
    } else assert(result.payout.empty());
  }
  assert(reward.unissued==1555*COIN && reward.settled==5*COIN && reward.pending.empty());
  reward={};reg=R::Genesis(std::string(64,'a'));
  for(int h=1;h<=50040;++h){
    reg.height=h-1;
    if(h==49981){
      std::string id=std::string(64,'a');
      reg.records[id]=R::Participant{id+":0",22,{}};
      for(int i=9724;i<=9995;++i) reg.records[id].heartbeats.insert(i);
    }
    auto result=P::Connect(reward,reg,{},bindings);
    reward=result.state;
    if(h==50040) assert(P::Sum(result.payout)==59*COIN);
  }
  assert(reward.unissued==49980*COIN && reward.settled==59*COIN);
  std::cout<<"PASS native reward schedule, settlement, unissued and special epoch\n";
}
