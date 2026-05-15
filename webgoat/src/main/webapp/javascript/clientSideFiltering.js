var dataFetched = false;

function selectUser(){

		var newEmployeeID = document.getElementById("UserSelect").options[document.getElementById("UserSelect").selectedIndex].value;

	    if (navigator.userAgent.indexOf("MSIE ") == -1)
    {
			document.getElementById("employeeRecord").innerHTML = document.getElementById(newEmployeeID).innerHTML;
    }
    else
    {
    		//IE is a buggy ....

		var TR = document.createElement("tr");
    	var TD0 = document.createElement("td");
    	var TD1 = document.createElement("td");
    	var TD2 = document.createElement("td");
    	var TD3 = document.createElement("td");
    	var TD4 = document.createElement("td");
    	
    	var text0 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[0].firstChild.nodeValue);
    	var text1 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[1].firstChild.nodeValue);
    	var text2 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[2].firstChild.nodeValue);
    	var text3 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[3].firstChild.nodeValue);
    	var text4 = document.createTextNode(document.getElementById(newEmployeeID).childNodes[4].firstChild.nodeValue);

    	TD0.appendChild(text0);
    	TD1.appendChild(text1);
    	TD2.appendChild(text2);
    	TD3.appendChild(text3);
    	TD4.appendChild(text4);
    	
    	TR.appendChild(TD0);
    	TR.appendChild(TD1);
    	TR.appendChild(TD2);
    	TR.appendChild(TD3);
    	TR.appendChild(TD4);
    	
    	document.getElementById("employeeRecord").appendChild(TR);    	
    }   
    
}


function fetchUserData(){
	if(!dataFetched){
		dataFetched = true;		
		ajaxFunction(document.getElementById("userID").value);
	}
}





function ajaxFunction(userId)
  {
         
	var xmlHttp;
  try
    {

    // Firefox, Opera 8.0+, Safari
    xmlHttp=new XMLHttpRequest();

    }
  catch (e)
    {
 
    // Internet Explorer
    try
      {
      xmlHttp=new ActiveXObject("Msxml2.XMLHTTP");
      }
    catch (e)
      {
      try
        {
       
        xmlHttp=new ActiveXObject("Microsoft.XMLHTTP");
        }
      catch (e)
        {
        alert("Your browser does not support AJAX!");
        return false;
        }
      }
    }
    xmlHttp.onreadystatechange=function()
      {
      var result = xmlHttp.responseText;

      if(xmlHttp.readyState==4)
        {
        	//We need to do this because IE is buggy
        	var newdiv = document.createElement("div");
        	// Fix for XSS (CWE-79): the server response is influenced by user input
        	// (the userID parameter), so it must not be assigned directly to
        	// innerHTML. Parse the response as HTML, strip any executable content
        	// (script tags, event-handler attributes, javascript: URLs), and then
        	// adopt the sanitized nodes into the document.
        	appendSanitizedHtml(newdiv, result);
        	var container = document.getElementById("hiddenEmployeeRecords");
        	container.appendChild(newdiv);
        }
      }
    xmlHttp.open("GET","lessons/Ajax/clientSideFiltering.jsp?userId=" + encodeURIComponent(userId),true);
    xmlHttp.send(null);
  }

// Safely parses an HTML fragment and appends the resulting nodes to `target`,
// removing any <script> elements, inline event-handler attributes (on*) and
// javascript: URLs that could otherwise execute attacker-controlled code when
// inserted via innerHTML.
function appendSanitizedHtml(target, html) {
    if (html == null) { return; }
    var parser = new DOMParser();
    var doc = parser.parseFromString(String(html), "text/html");

    // Walk every element in the parsed document and remove anything that
    // could execute script. We do this before adopting the nodes so no
    // event handler can fire while the tree is being moved.
    var elements = doc.body.querySelectorAll("*");
    for (var i = 0; i < elements.length; i++) {
        var el = elements[i];
        var tag = (el.tagName || "").toUpperCase();
        if (tag === "SCRIPT" || tag === "IFRAME" || tag === "OBJECT" ||
            tag === "EMBED" || tag === "LINK" || tag === "META" ||
            tag === "STYLE" || tag === "BASE") {
            el.parentNode && el.parentNode.removeChild(el);
            continue;
        }
        // Strip dangerous attributes (event handlers and javascript: URLs).
        var attrs = el.attributes;
        for (var j = attrs.length - 1; j >= 0; j--) {
            var attr = attrs[j];
            var name = attr.name.toLowerCase();
            var value = (attr.value || "").replace(/\s+/g, "").toLowerCase();
            if (name.indexOf("on") === 0 ||
                ((name === "href" || name === "src" || name === "xlink:href" ||
                  name === "action" || name === "formaction") &&
                 value.indexOf("javascript:") === 0)) {
                el.removeAttribute(attr.name);
            }
        }
    }

    // Move the sanitized children into the target node.
    while (doc.body.firstChild) {
        target.appendChild(doc.body.firstChild);
    }
}